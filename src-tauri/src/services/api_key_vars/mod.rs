//! API Key 变量：在「设置 → API Key 变量」中定义、由本机脚本自动刷新的命名 Key。
//!
//! 供应商的 API Key 字段写 `{{NAME}}` 引用变量（数据库保存字面模板），在用到 Key 的
//! 地方再解析（见 [`resolve`]）。刷新只更新正在使用的切换式供应商及原生配置中已启用的累加式供应商。

pub mod resolve;
pub mod runner;
pub mod template;
pub(crate) mod unauthorized;

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::sync::Notify;
use tokio::task::JoinSet;

use crate::app_config::AppType;
use crate::database::ApiKeyVarRecord;
use crate::database::Database;
use crate::error::AppError;
use crate::store::AppState;

pub use resolve::RefStatus;
pub use runner::{ApiKeyRefreshConfig, ApiKeyRefreshState, RefreshReason, ResolvedScript};

use runner::{
    mask_key, needs_refresh, next_due_ms, now_ms, run_script, should_refresh_on_switch, RunFailure,
    ScriptContext, ScriptRun,
};

pub const EVENT_REFRESHED: &str = "api-key-var-refreshed";
pub const EVENT_REFRESH_FAILED: &str = "api-key-var-refresh-failed";
pub const SWITCH_REFRESH_FAILED_WARNING_PREFIX: &str = "api_key_var_refresh_failed:";
const SCHEDULER_TICK: Duration = Duration::from_secs(60);
const MIN_SCHEDULER_WAIT: Duration = Duration::from_millis(1);
const MAX_CONCURRENT_REFRESHES: usize = 4;

// ---------------------------------------------------------------------------
// 前端视图
// ---------------------------------------------------------------------------

/// 引用某变量的供应商
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct VarReference {
    pub app: String,
    pub provider_id: String,
    pub provider_name: String,
    pub is_current: bool,
}

/// 返回前端的变量信息（只含掩码值）
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyVarView {
    pub name: String,
    pub enabled: bool,
    pub script_dir: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lead_time_secs: Option<u64>,
    pub retry_count: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked_value: Option<String>,
    pub has_value: bool,
    pub state: ApiKeyRefreshState,
    pub references: Vec<VarReference>,
}

/// 前端提交的变量定义
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiKeyVarInput {
    pub name: String,
    #[serde(default)]
    pub script_dir: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub timeout_secs: Option<u64>,
    #[serde(default)]
    pub lead_time_secs: Option<u64>,
    #[serde(default)]
    pub retry_count: u8,
}

impl ApiKeyVarInput {
    fn config(&self) -> ApiKeyRefreshConfig {
        ApiKeyRefreshConfig {
            enabled: self.enabled,
            script_dir: self.script_dir.trim().to_string(),
            timeout_secs: self.timeout_secs,
            lead_time_secs: self.lead_time_secs,
            retry_count: self.retry_count.min(runner::MAX_RETRY_COUNT),
        }
    }
}

/// 一次刷新的结果（事件 payload / 命令返回值）
#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct RefreshOutcome {
    pub success: bool,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_script: Option<String>,
    pub needs_attention: bool,
    /// 失败且当前值已过期（或从未获取成功）
    pub value_expired: bool,
    /// 当前是否持有可用值（用于区分“从未获取”与“已有旧值过期”）
    pub has_value: bool,
    /// 刷新触发原因（startup/scheduled/switch/manual/retry/unauthorized）
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    /// 重写了 live 配置的供应商
    pub updated_providers: Vec<VarReference>,
    /// 重写 live 失败的说明
    pub live_errors: Vec<String>,
}

/// 测试脚本结果（不保存）
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TestOutcome {
    pub api_key_masked: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refresh_after: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    pub file: String,
}

/// 供应商表单中某个字段的引用检查结果
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefCheck {
    pub name: String,
    pub status: RefStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked_value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<i64>,
}

// ---------------------------------------------------------------------------
// 校验与查询
// ---------------------------------------------------------------------------

pub fn validate_name(name: &str) -> Result<(), AppError> {
    if resolve::is_valid_name(name) {
        return Ok(());
    }
    Err(AppError::localized(
        "api_key_vars.name_invalid",
        format!("变量名 {name} 无效：只能包含大写字母、数字和下划线，不能以数字开头，不能以 CC_SWITCH_ 开头，最长 64 个字符"),
        format!("Invalid variable name {name}: use A-Z, 0-9 and _, not starting with a digit or CC_SWITCH_, at most 64 characters"),
    ))
}

fn var_not_found(name: &str) -> AppError {
    AppError::localized(
        "api_key_vars.not_found",
        format!("API Key 变量 {name} 不存在"),
        format!("API key variable {name} does not exist"),
    )
}

fn current_provider_id(db: &Database, app: &AppType) -> Option<String> {
    crate::mode::current::provider_for(db, app, crate::mode::current::Purpose::InUse)
        .ok()
        .flatten()
}

/// 所有供应商对变量的引用：name -> 引用列表
pub fn all_references(db: &Database) -> Result<HashMap<String, Vec<VarReference>>, AppError> {
    let mut out: HashMap<String, Vec<VarReference>> = HashMap::new();
    for app in resolve::supported_apps() {
        let providers = db.get_all_providers(&app)?;
        let current = current_provider_id(db, &app);
        for provider in providers.values() {
            for name in resolve::referenced_vars(&app, &provider.settings_config) {
                out.entry(name).or_default().push(VarReference {
                    app: app.as_str().to_string(),
                    provider_id: provider.id.clone(),
                    provider_name: provider.name.clone(),
                    is_current: current.as_deref() == Some(provider.id.as_str()),
                });
            }
        }
    }
    for provider in db.get_all_universal_providers()?.values() {
        if let Some(name) = resolve::parse_ref(&provider.api_key) {
            out.entry(name.to_string()).or_default().push(VarReference {
                app: "universal".to_string(),
                provider_id: provider.id.clone(),
                provider_name: provider.name.clone(),
                is_current: false,
            });
        }
    }
    Ok(out)
}

fn to_view(mut rec: ApiKeyVarRecord, refs: &HashMap<String, Vec<VarReference>>) -> ApiKeyVarView {
    // Older versions may already have persisted a key in a script message.
    let mut secrets = resolve::known_values(&rec.name);
    secrets.extend(rec.value.iter().cloned());
    let secrets: Vec<_> = secrets.iter().map(String::as_str).collect();
    rec.state.last_message = runner::sanitize_message(rec.state.last_message.as_deref(), &secrets);
    ApiKeyVarView {
        references: refs.get(&rec.name).cloned().unwrap_or_default(),
        name: rec.name,
        enabled: rec.config.enabled,
        script_dir: rec.config.script_dir,
        timeout_secs: rec.config.timeout_secs,
        lead_time_secs: rec.config.lead_time_secs,
        retry_count: rec.config.retry_count,
        has_value: rec.value.is_some(),
        masked_value: rec.value.as_deref().map(mask_key),
        state: rec.state,
    }
}

pub fn list_views(db: &Database) -> Result<Vec<ApiKeyVarView>, AppError> {
    let refs = all_references(db)?;
    Ok(db
        .list_api_key_vars()?
        .into_iter()
        .map(|rec| to_view(rec, &refs))
        .collect())
}

/// 检查一份（表单中的）供应商配置里的引用
pub fn check_refs(
    db: &Database,
    app: &AppType,
    settings: &serde_json::Value,
) -> Result<Vec<RefCheck>, AppError> {
    let mut out = Vec::new();
    for (_, value) in resolve::key_field_entries(app, settings) {
        if resolve::is_malformed_ref(&value) {
            out.push(RefCheck {
                name: value.trim().to_string(),
                status: RefStatus::Malformed,
                masked_value: None,
                expires_at: None,
            });
            continue;
        }
        let Some(name) = resolve::parse_ref(&value) else {
            continue;
        };
        if out.iter().any(|c: &RefCheck| c.name == name) {
            continue;
        }
        let (status, v) = resolve::lookup(name);
        let expires_at = db
            .get_api_key_var(name)?
            .and_then(|rec| rec.state.expires_at);
        out.push(RefCheck {
            name: name.to_string(),
            status,
            masked_value: v.as_deref().map(mask_key),
            expires_at,
        });
    }
    Ok(out)
}

/// 检查单个值（前端 Key 输入框实时校验用）
pub fn check_value(db: &Database, value: &str) -> Result<Option<RefCheck>, AppError> {
    if resolve::is_malformed_ref(value) {
        return Ok(Some(RefCheck {
            name: value.trim().to_string(),
            status: RefStatus::Malformed,
            masked_value: None,
            expires_at: None,
        }));
    }
    let Some(name) = resolve::parse_ref(value) else {
        return Ok(None);
    };
    let (status, v) = resolve::lookup(name);
    Ok(Some(RefCheck {
        name: name.to_string(),
        status,
        masked_value: v.as_deref().map(mask_key),
        expires_at: db
            .get_api_key_var(name)?
            .and_then(|rec| rec.state.expires_at),
    }))
}

// ---------------------------------------------------------------------------
// 增删改
// ---------------------------------------------------------------------------

/// 新增 / 修改变量。改名时自动改写所有供应商中的引用。
pub fn upsert(
    state: &AppState,
    input: &ApiKeyVarInput,
    original_name: Option<&str>,
) -> Result<ApiKeyVarView, AppError> {
    let name = input.name.trim();
    validate_name(name)?;
    let config = input.config();
    if config.enabled {
        runner::resolve_script(&config.script_dir)?;
    }
    if let Some(t) = config.timeout_secs {
        if !(runner::MIN_TIMEOUT_SECS..=runner::MAX_TIMEOUT_SECS).contains(&t) {
            return Err(AppError::localized(
                "api_key_vars.timeout_invalid",
                format!(
                    "超时需在 {}–{} 秒之间",
                    runner::MIN_TIMEOUT_SECS,
                    runner::MAX_TIMEOUT_SECS
                ),
                format!(
                    "Timeout must be between {} and {} seconds",
                    runner::MIN_TIMEOUT_SECS,
                    runner::MAX_TIMEOUT_SECS
                ),
            ));
        }
    }
    let db = &state.db;
    let original = original_name.map(str::trim).filter(|o| !o.is_empty());
    if let Some(orig) = original {
        if db.get_api_key_var(orig)?.is_none() {
            return Err(var_not_found(orig));
        }
    }
    let renaming = original.is_some_and(|o| o != name);
    if (original.is_none() || renaming) && db.get_api_key_var(name)?.is_some() {
        return Err(AppError::localized(
            "api_key_vars.name_duplicate",
            format!("变量名 {name} 已存在"),
            format!("Variable name {name} already exists"),
        ));
    }

    let record = db.upsert_api_key_var(original, name, &config)?;

    if renaming {
        let old = original.unwrap_or_default();
        evict_var_lock(old);
        log::info!("[ApiKeyVars] 变量 {old} 改名为 {name}，已在同一事务中更新供应商引用");
    }
    wake_scheduler();
    let refs = all_references(db)?;
    Ok(to_view(record, &refs))
}

/// 删除变量：仍被引用时拒绝
pub fn delete(state: &AppState, name: &str) -> Result<(), AppError> {
    use crate::database::DeleteApiKeyVarOutcome;

    match state.db.delete_api_key_var_if_unused(name)? {
        DeleteApiKeyVarOutcome::Deleted => {
            evict_var_lock(name);
            Ok(())
        }
        DeleteApiKeyVarOutcome::NotFound => Err(var_not_found(name)),
        DeleteApiKeyVarOutcome::InUse(references) => {
            let names = references
                .iter()
                .map(|r| format!("{}/{}", r.app, r.provider_name))
                .collect::<Vec<_>>()
                .join(", ");
            Err(AppError::localized(
                "api_key_vars.in_use",
                format!("变量 {name} 正被以下供应商引用，无法删除：{names}"),
                format!(
                "Variable {name} is referenced by these providers and cannot be deleted: {names}"
            ),
            ))
        }
    }
}

pub(crate) fn is_official_provider(
    app_type: &AppType,
    provider: &crate::provider::Provider,
) -> bool {
    match app_type {
        AppType::Claude => crate::services::provider::claude_official::is_official(provider),
        AppType::Codex => crate::services::provider::codex_direct::is_official(provider),
        AppType::Agy => crate::services::provider::agy_direct::is_official(provider),
        AppType::Kimi => crate::kimi_config::is_official_provider(&provider.settings_config),
        AppType::Copilot => crate::services::provider::copilot_direct::is_official(provider),
        AppType::WorkBuddy => crate::workbuddy_config::is_official_provider(provider),
        AppType::Codebuddy => crate::codebuddy_config::is_official_provider(provider),
        _ => provider.has_official_category(),
    }
}

/// 切换前检查：目标供应商引用的变量都能解析
pub fn ensure_provider_resolvable(
    app: &AppType,
    settings: &serde_json::Value,
) -> Result<(), AppError> {
    resolve::ensure_resolvable(app, settings)
}

/// Validate a provider immediately before activation. A retained key can be
/// used after a refresh failure while its reported expiration is still ahead.
pub fn ensure_provider_switchable(
    db: &Database,
    app: &AppType,
    settings: &serde_json::Value,
) -> Result<(), AppError> {
    ensure_provider_resolvable(app, settings)?;
    let now = now_ms();
    for name in resolve::referenced_vars(app, settings) {
        if db
            .get_api_key_var(&name)?
            .is_some_and(|record| record.state.expires_at.is_some_and(|time| time <= now))
        {
            return Err(AppError::localized(
                    "api_key_vars.expired",
                    format!("API Key 变量 {name} 已过期，请先成功刷新后再切换供应商"),
                    format!("API key variable {name} has expired; refresh it successfully before switching providers"),
                ));
        }
    }
    Ok(())
}

/// Re-project cached API-key values into the live configuration after startup.
///
/// Providers are read from the database so their stored `{{NAME}}` templates
/// remain the source of truth. `sync_api_key_var_for_provider` limits writes
/// to the current switch-mode provider and already-present additive nodes,
/// preserving proxy and database-only provider contracts.
pub fn reconcile_cached_values(state: &AppState) -> Result<Vec<String>, AppError> {
    let mut errors = Vec::new();
    let mut updated = 0usize;

    for app in resolve::supported_apps() {
        let providers = match state.db.get_all_providers(&app) {
            Ok(providers) => providers,
            Err(error) => {
                let message = format!("{}: {error}", app.as_str());
                log::warn!("[ApiKeyVars] startup provider loading failed {message}");
                errors.push(message);
                continue;
            }
        };
        for provider in providers.values() {
            if resolve::referenced_vars(&app, &provider.settings_config).is_empty() {
                continue;
            }

            // Do not project a provider when any of its references is missing,
            // disabled, or expired. A valid reference must not mask another
            // stale value in the same stored template.
            if let Err(error) =
                ensure_provider_switchable(&state.db, &app, &provider.settings_config)
            {
                let message = format!("{}/{}: {error}", app.as_str(), provider.name);
                log::warn!("[ApiKeyVars] startup live reconciliation skipped {message}");
                errors.push(message);
                continue;
            }

            match crate::services::ProviderService::sync_api_key_var_for_provider(
                state,
                &app,
                &provider.id,
            ) {
                Ok(true) => updated += 1,
                Ok(false) => {}
                Err(error) => {
                    let message = format!("{}/{}: {error}", app.as_str(), provider.name);
                    log::warn!("[ApiKeyVars] startup live reconciliation failed {message}");
                    errors.push(message);
                }
            }
        }
    }

    if updated > 0 {
        log::info!("[ApiKeyVars] startup live reconciliation updated {updated} provider(s)");
    }
    Ok(errors)
}

/// Retry a startup projection once after a brief delay. The retry uses the
/// current cache and the same mode/membership guards; it never runs a script.
pub async fn reconcile_cached_values_on_startup(state: &AppState) -> Result<Vec<String>, AppError> {
    let errors = reconcile_cached_values(state)?;
    if errors.is_empty() {
        return Ok(errors);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    reconcile_cached_values(state)
}

// ---------------------------------------------------------------------------
// 刷新
// ---------------------------------------------------------------------------

#[derive(Default)]
struct RefreshLock {
    mutex: tokio::sync::Mutex<()>,
    completed: AtomicU64,
    last_outcome: Mutex<Option<RefreshOutcome>>,
}

fn lock_map() -> &'static Mutex<HashMap<String, Arc<RefreshLock>>> {
    static LOCKS: OnceLock<Mutex<HashMap<String, Arc<RefreshLock>>>> = OnceLock::new();
    LOCKS.get_or_init(Default::default)
}

fn var_lock(name: &str) -> Arc<RefreshLock> {
    let mut guard = lock_map().lock().unwrap_or_else(|e| e.into_inner());
    guard.entry(name.to_string()).or_default().clone()
}

fn evict_var_lock(name: &str) {
    let mut guard = lock_map().lock().unwrap_or_else(|e| e.into_inner());
    guard.remove(name);
}

/// 执行脚本（异步，不写库）
async fn execute(rec: &ApiKeyVarRecord, reason: RefreshReason) -> Result<ScriptRun, RunFailure> {
    let ctx = ScriptContext {
        var_name: rec.name.clone(),
        reason: reason.as_str(),
        current_expires_at: rec.state.expires_at,
    };
    let node_setting = crate::settings::get_settings().api_key_refresh_node_path;
    let mut secrets: Vec<String> = rec.value.iter().cloned().collect();
    secrets.extend(resolve::known_values(&rec.name));
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    log::info!("[ApiKeyVars] {} 开始刷新（{}）", rec.name, reason.as_str());
    run_script(&rec.config, &ctx, node_setting.as_deref(), &secrets).await
}

/// Retries only one automatic refresh cycle. The regular scheduler backoff
/// still handles later cycles. Before each retry, re-read the record so an
/// edit, rename, deletion, or disable cannot run the stale script again.
fn extra_attempts_for_refresh(cfg: &ApiKeyRefreshConfig, reason: RefreshReason) -> u8 {
    match reason {
        RefreshReason::Startup
        | RefreshReason::Scheduled
        | RefreshReason::Retry
        | RefreshReason::Unauthorized => cfg.retry_count.min(runner::MAX_RETRY_COUNT),
        _ => 0,
    }
}

async fn execute_scheduled_with_retries(
    state: &AppState,
    rec: &ApiKeyVarRecord,
    reason: RefreshReason,
) -> Result<ScriptRun, RunFailure> {
    execute_with_retries(state, rec, reason, || execute(rec, reason)).await
}

async fn execute_with_retries<F, Fut>(
    state: &AppState,
    rec: &ApiKeyVarRecord,
    reason: RefreshReason,
    mut execute_attempt: F,
) -> Result<ScriptRun, RunFailure>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<ScriptRun, RunFailure>>,
{
    let retries = extra_attempts_for_refresh(&rec.config, reason);
    let mut result = execute_attempt().await;
    for attempt in 0..retries {
        let Err(failure) = &result else {
            break;
        };
        if failure.permanent {
            break;
        }
        let db = state.db.clone();
        let name = rec.name.clone();
        let current = match tauri::async_runtime::spawn_blocking(move || db.get_api_key_var(&name))
            .await
        {
            Ok(Ok(Some(current))) => current,
            Ok(Ok(None)) => break,
            Ok(Err(error)) => {
                log::warn!("[ApiKeyVars] {} 重试前读取配置失败: {error}", rec.name);
                break;
            }
            Err(error) => {
                log::warn!("[ApiKeyVars] {} 重试前读取任务失败: {error}", rec.name);
                break;
            }
        };
        if current.created_at != rec.created_at
            || current.updated_at != rec.updated_at
            || !current.config.enabled
        {
            break;
        }
        log::warn!(
            "[ApiKeyVars] {} 刷新失败，执行第 {}/{} 次额外重试",
            rec.name,
            attempt + 1,
            retries
        );
        result = execute_attempt().await;
    }
    result
}

/// 更新引用 `name` 且已启用的供应商，逐项报告失败；不能启用仅保存在库中的供应商。
pub fn propagate(state: &AppState, name: &str) -> (Vec<VarReference>, Vec<String>) {
    let mut updated = Vec::new();
    let mut errors = Vec::new();
    for app in resolve::supported_apps() {
        let providers = match state.db.get_all_providers(&app) {
            Ok(providers) => providers,
            Err(error) => {
                errors.push(format!("{}: {error}", app.as_str()));
                continue;
            }
        };
        let current = current_provider_id(&state.db, &app);
        for provider in providers.values() {
            if !resolve::referenced_vars(&app, &provider.settings_config)
                .iter()
                .any(|n| n == name)
            {
                continue;
            }
            match crate::services::ProviderService::sync_api_key_var_for_provider(
                state,
                &app,
                &provider.id,
            ) {
                Ok(true) => updated.push(VarReference {
                    app: app.as_str().to_string(),
                    provider_id: provider.id.clone(),
                    provider_name: provider.name.clone(),
                    is_current: current.as_deref() == Some(provider.id.as_str()),
                }),
                Ok(false) => {}
                Err(error) => {
                    log::warn!(
                        "[ApiKeyVars] 变量 {name} 刷新后重写 {}/{} live 配置失败: {error}",
                        app.as_str(),
                        provider.name
                    );
                    errors.push(format!("{}/{}: {error}", app.as_str(), provider.name));
                }
            }
        }
    }
    (updated, errors)
}

/// Reuse the completed attempt, including a failure, when another caller waited
/// for its lock. A successful attempt may still need to finish live projection.
fn merged_refresh_outcome(state: &AppState, name: &str) -> Result<RefreshOutcome, AppError> {
    let rec = state
        .db
        .get_api_key_var(name)?
        .ok_or_else(|| var_not_found(name))?;
    if rec.state.consecutive_failures > 0 {
        return Ok(RefreshOutcome {
            name: rec.name,
            error: rec.state.last_error,
            needs_attention: rec.state.needs_attention,
            expires_at: rec.state.expires_at,
            value_expired: rec.value.is_none()
                || rec.state.expires_at.is_some_and(|t| t <= now_ms()),
            ..Default::default()
        });
    }
    let mut outcome = RefreshOutcome {
        success: true,
        name: rec.name.clone(),
        masked_value: rec.value.as_deref().map(mask_key),
        expires_at: rec.state.expires_at,
        resolved_script: rec.state.resolved_script.clone(),
        ..Default::default()
    };
    if rec.config.enabled {
        let (updated, errors) = propagate(state, &rec.name);
        outcome.updated_providers = updated;
        outcome.live_errors = errors;
    }
    Ok(outcome)
}

/// 把脚本结果写回变量（同步；会写库并传播到 live）
pub fn commit_result(
    state: &AppState,
    name: &str,
    result: Result<ScriptRun, RunFailure>,
) -> Result<RefreshOutcome, AppError> {
    let rec = state
        .db
        .get_api_key_var(name)?
        .ok_or_else(|| var_not_found(name))?;
    commit_result_for_snapshot(state, rec, result, None)
}

/// Commits the result for the exact record that launched the script. The DAO
/// compares this snapshot atomically so an old script cannot overwrite a newer
/// edit, rename, deletion, or same-name recreation.
fn commit_result_for_snapshot(
    state: &AppState,
    rec: ApiKeyVarRecord,
    result: Result<ScriptRun, RunFailure>,
    reason: Option<RefreshReason>,
) -> Result<RefreshOutcome, AppError> {
    let name = &rec.name;
    let mut st = rec.state.clone();
    let now = now_ms();
    st.last_attempt_at = Some(now);
    let mut outcome = RefreshOutcome {
        name: name.to_string(),
        reason: reason.map(|r| r.as_str().to_string()).unwrap_or_default(),
        ..Default::default()
    };
    let new_value = match result {
        Ok(run) => {
            st.expires_at = run.output.expires_at;
            st.refresh_after = run.output.refresh_after;
            st.last_success_at = Some(now);
            st.last_error = None;
            let mut secrets = resolve::known_values(name);
            secrets.extend(rec.value.iter().cloned());
            secrets.push(run.output.api_key.clone());
            let secrets: Vec<_> = secrets.iter().map(String::as_str).collect();
            let message = runner::sanitize_message(run.output.message.as_deref(), &secrets);
            st.last_message = message.clone();
            st.resolved_script = Some(run.resolved_file.clone());
            st.consecutive_failures = 0;
            st.needs_attention = false;
            outcome.success = true;
            outcome.masked_value = Some(mask_key(&run.output.api_key));
            outcome.expires_at = run.output.expires_at;
            outcome.message = message;
            outcome.resolved_script = Some(run.resolved_file);
            log::info!(
                "[ApiKeyVars] {name} 刷新成功，value={}，expiresAt={:?}",
                outcome.masked_value.as_deref().unwrap_or_default(),
                st.expires_at
            );
            Some(run.output.api_key)
        }
        Err(failure) => {
            st.consecutive_failures = st.consecutive_failures.saturating_add(1);
            st.last_error = Some(failure.error.clone());
            if failure.permanent {
                st.needs_attention = true;
            }
            outcome.error = Some(failure.error.clone());
            outcome.needs_attention = st.needs_attention;
            outcome.value_expired =
                rec.value.is_none() || st.expires_at.is_some_and(|expires_at| now >= expires_at);
            outcome.expires_at = st.expires_at;
            log::warn!(
                "[ApiKeyVars] {name} 刷新失败（第 {} 次）: {}",
                st.consecutive_failures,
                failure.error
            );
            None
        }
    };
    outcome.has_value = new_value.is_some() || rec.value.is_some();
    if !state
        .db
        .update_api_key_var_result_if_current(&rec, new_value.as_deref(), &st)?
    {
        return Err(AppError::Conflict(format!(
            "API Key 变量 {name} 在刷新期间已被修改，已丢弃旧脚本结果"
        )));
    }
    if outcome.success && rec.config.enabled {
        let (updated, errors) = propagate(state, name);
        outcome.updated_providers = updated;
        outcome.live_errors = errors;
    }
    Ok(outcome)
}

/// 完整刷新流程（加锁 → 执行 → 写回 → 传播 → 事件）
pub async fn refresh_var(
    app: &tauri::AppHandle,
    name: &str,
    reason: RefreshReason,
) -> Result<RefreshOutcome, AppError> {
    refresh_var_for(app, name, reason).await
}

async fn refresh_var_for<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    name: &str,
    reason: RefreshReason,
) -> Result<RefreshOutcome, AppError> {
    use tauri::Manager;

    let lock = var_lock(name);
    let completed = lock.completed.load(Ordering::Acquire);
    let _guard = lock.mutex.lock().await;

    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| AppError::Message("应用状态不可用".to_string()))?
        .inner()
        .clone();
    if completed != lock.completed.load(Ordering::Acquire) {
        let cached = lock
            .last_outcome
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        if let Some(prev) = cached {
            if !prev.success || prev.live_errors.is_empty() {
                return Ok(prev);
            }
        }
        let name = name.to_string();
        return tauri::async_runtime::spawn_blocking(move || merged_refresh_outcome(&state, &name))
            .await
            .map_err(|e| AppError::Message(format!("刷新任务执行失败: {e}")))?;
    }
    let db = state.db.clone();
    let name_for_lookup = name.to_string();
    let rec = tauri::async_runtime::spawn_blocking(move || db.get_api_key_var(&name_for_lookup))
        .await
        .map_err(|e| AppError::Message(format!("读取 API Key 变量失败: {e}")))??
        .ok_or_else(|| var_not_found(name))?;
    if !rec.config.enabled && reason != RefreshReason::Manual {
        return Err(AppError::localized(
            "api_key_vars.disabled",
            format!("变量 {name} 已停用"),
            format!("Variable {name} is disabled"),
        ));
    }

    let _active = resolve::begin_refresh(name, false);
    let outcome = run_refresh(&state, rec, reason, |outcome, was_failing| {
        notify_refresh_for(app, outcome, was_failing)
    })
    .await?;
    *lock.last_outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome.clone());
    lock.completed.fetch_add(1, Ordering::Release);
    Ok(outcome)
}

async fn run_refresh(
    state: &AppState,
    rec: ApiKeyVarRecord,
    reason: RefreshReason,
    notify: impl FnOnce(&RefreshOutcome, bool),
) -> Result<RefreshOutcome, AppError> {
    let was_failing = rec.state.consecutive_failures > 0 || rec.state.needs_attention;
    let result = execute_scheduled_with_retries(state, &rec, reason).await;
    let state = state.clone();
    let outcome = tauri::async_runtime::spawn_blocking(move || {
        commit_result_for_snapshot(&state, rec, result, Some(reason))
    })
    .await
    .map_err(|e| AppError::Message(format!("刷新任务执行失败: {e}")))??;

    notify(&outcome, was_failing);
    Ok(outcome)
}

fn notify_refresh(app: &tauri::AppHandle, outcome: &RefreshOutcome, was_failing: bool) {
    notify_refresh_for(app, outcome, was_failing);
}

fn notify_refresh_for<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    outcome: &RefreshOutcome,
    was_failing: bool,
) {
    use tauri::Emitter;
    let event = if outcome.success {
        EVENT_REFRESHED
    } else {
        EVENT_REFRESH_FAILED
    };
    if let Err(e) = app.emit(event, outcome) {
        log::warn!("[ApiKeyVars] 发送事件失败: {e}");
    }
    if was_failing == outcome.success || !outcome.success {
        if let Some(wry) = (app as &dyn std::any::Any).downcast_ref::<tauri::AppHandle>() {
            crate::tray::refresh_tray_menu(wry);
        }
    }
}

/// Refresh before switching. Failures warn while the previous key is valid;
/// expired, missing, or disabled references block activation.
pub async fn refresh_before_switch<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    app_type: &AppType,
    id: &str,
) -> Result<Option<String>, AppError> {
    use tauri::Manager;
    if !resolve::supports_app(app_type) {
        return Ok(None);
    }
    let state = app
        .try_state::<AppState>()
        .ok_or_else(|| AppError::Message("应用状态不可用".to_string()))?
        .inner()
        .clone();
    let app_for_lookup = app_type.clone();
    let id_for_lookup = id.to_string();
    let state_for_lookup = state.clone();
    let (is_official, to_refresh) = tauri::async_runtime::spawn_blocking(
        move || -> Result<(bool, Vec<String>), AppError> {
            let provider = state_for_lookup
                .db
                .get_provider_by_id(&id_for_lookup, &app_for_lookup)?
                .ok_or_else(|| AppError::InvalidInput(format!("供应商 {id_for_lookup} 不存在")))?;
            if is_official_provider(&app_for_lookup, &provider) {
                return Ok((true, Vec::new()));
            }
            let names = resolve::referenced_vars(&app_for_lookup, &provider.settings_config);
            let now = now_ms();
            let mut to_refresh = Vec::new();
            for name in names {
                let Some(rec) = state_for_lookup.db.get_api_key_var(&name)? else {
                    continue;
                };
                if should_refresh_on_switch(&rec.config, &rec.state, now) {
                    to_refresh.push(name);
                }
            }
            Ok((false, to_refresh))
        },
    )
    .await
    .map_err(|e| AppError::Message(format!("检查 API Key 变量失败: {e}")))??;
    if is_official {
        return Ok(None);
    }
    let mut warnings = Vec::new();
    for name in to_refresh {
        match refresh_var_for(app, &name, RefreshReason::Switch).await {
            Ok(outcome) if outcome.success => {}
            Ok(outcome) => warnings.push(format!(
                "API Key 变量 {name} 刷新失败: {}",
                outcome.error.unwrap_or_default()
            )),
            Err(e) => warnings.push(format!("API Key 变量 {name} 刷新失败: {e}")),
        }
    }
    let app_for_check = app_type.clone();
    let id_for_check = id.to_string();
    tauri::async_runtime::spawn_blocking(move || -> Result<(), AppError> {
        let provider = state
            .db
            .get_provider_by_id(&id_for_check, &app_for_check)?
            .ok_or_else(|| AppError::InvalidInput(format!("供应商 {id_for_check} 不存在")))?;
        ensure_provider_switchable(&state.db, &app_for_check, &provider.settings_config)
    })
    .await
    .map_err(|e| AppError::Message(format!("校验 API Key 变量失败: {e}")))??;
    Ok((!warnings.is_empty())
        .then(|| format!("{SWITCH_REFRESH_FAILED_WARNING_PREFIX} {}", warnings.join("; "))))
}

/// 测试脚本（不保存）
pub async fn test_script(input: &ApiKeyVarInput) -> Result<TestOutcome, AppError> {
    let mut cfg = input.config();
    cfg.enabled = true;
    let ctx = ScriptContext {
        var_name: input.name.trim().to_string(),
        reason: RefreshReason::Test.as_str(),
        current_expires_at: None,
    };
    let node_setting = crate::settings::get_settings().api_key_refresh_node_path;
    match run_script(&cfg, &ctx, node_setting.as_deref(), &[]).await {
        Ok(run) => Ok(TestOutcome {
            api_key_masked: mask_key(&run.output.api_key),
            expires_at: run.output.expires_at,
            refresh_after: run.output.refresh_after,
            message: runner::sanitize_message(
                run.output.message.as_deref(),
                &[&run.output.api_key],
            ),
            file: run.resolved_file,
        }),
        Err(failure) => Err(AppError::Message(failure.error)),
    }
}

/// 处于失败状态的变量（托盘问题区用）：(name, 错误摘要)
pub fn failing_vars(db: &Database) -> Vec<(String, String)> {
    db.list_api_key_vars()
        .unwrap_or_default()
        .into_iter()
        .filter(|v| {
            v.config.enabled && (v.state.consecutive_failures > 0 || v.state.needs_attention)
        })
        .map(|v| (v.name, v.state.last_error.unwrap_or_default()))
        .collect()
}

// ---------------------------------------------------------------------------
// 调度器
// ---------------------------------------------------------------------------

fn scheduler_notify() -> &'static Notify {
    static NOTIFY: OnceLock<Notify> = OnceLock::new();
    NOTIFY.get_or_init(Notify::new)
}

/// 配置变化后唤醒调度器立即重新检查
pub fn wake_scheduler() {
    scheduler_notify().notify_one();
}

/// 到期需要刷新的变量
pub fn due_vars(db: &Database, now: i64) -> Vec<(String, RefreshReason)> {
    let mut due: Vec<_> = db
        .list_api_key_vars()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| {
            let reason = if v.config.enabled
                && !v.state.needs_attention
                && resolve::rejection_pending(&v.name)
            {
                RefreshReason::Unauthorized
            } else if !needs_refresh(&v.config, &v.state, now) {
                return None;
            } else if v.state.consecutive_failures > 0 {
                RefreshReason::Retry
            } else {
                RefreshReason::Scheduled
            };
            Some((v.name, reason))
        })
        .collect();
    due.sort_by_key(|(_, reason)| *reason != RefreshReason::Unauthorized);
    due
}

/// Recheck under the same lock used by manual and switch-time refreshes. A
/// rotation or configuration edit can invalidate work between scan and dispatch.
async fn refresh_due_var(
    state: &AppState,
    name: &str,
    reason: RefreshReason,
    notify: impl FnOnce(&RefreshOutcome, bool),
) -> Result<(), AppError> {
    let lock = var_lock(name);
    let _guard = lock.mutex.lock().await;
    let db = state.db.clone();
    let name_for_lookup = name.to_string();
    let Some(rec) =
        tauri::async_runtime::spawn_blocking(move || db.get_api_key_var(&name_for_lookup))
            .await
            .map_err(|e| AppError::Message(format!("读取 API Key 变量失败: {e}")))??
    else {
        return Ok(());
    };
    if !rec.config.enabled || rec.state.needs_attention {
        return Ok(());
    }
    let rejected_only = reason == RefreshReason::Unauthorized;
    if !rejected_only && !needs_refresh(&rec.config, &rec.state, now_ms()) {
        return Ok(());
    }
    let active = resolve::begin_refresh(name, rejected_only);
    if !rejected_only || active.is_some() {
        let outcome = run_refresh(state, rec, reason, notify).await?;
        *lock.last_outcome.lock().unwrap_or_else(|e| e.into_inner()) = Some(outcome);
        lock.completed.fetch_add(1, Ordering::Release);
    }
    Ok(())
}

/// Fill free slots without dispatching a variable that is already running.
/// Completed task IDs are removed by the worker before it scans again.
fn spawn_due_refreshes<F, Fut>(
    tasks: &mut JoinSet<()>,
    in_flight: &mut HashMap<tokio::task::Id, String>,
    startup_pending: &mut HashSet<String>,
    due: Vec<(String, RefreshReason)>,
    refresh: F,
) where
    F: Fn(String, RefreshReason) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    for (name, reason) in due {
        if in_flight.values().any(|running| running == &name) {
            continue;
        }
        if tasks.len() >= MAX_CONCURRENT_REFRESHES {
            break;
        }
        let startup = startup_pending.remove(&name);
        let reason = if startup && reason == RefreshReason::Scheduled {
            RefreshReason::Startup
        } else {
            reason
        };
        let task = tasks.spawn(refresh(name.clone(), reason));
        in_flight.insert(task.id(), name);
    }
}

/// Sleeps until the nearest eligible automatic refresh, but never longer than
/// the regular minute tick. Running work is excluded because its completion
/// wakes the worker directly; work that cannot fit in a slot waits for the
/// same completion instead of creating a zero-duration select loop.
fn scheduler_wait_duration(
    db: &Database,
    now: i64,
    in_flight: &HashMap<tokio::task::Id, String>,
    task_count: usize,
) -> Duration {
    if task_count >= MAX_CONCURRENT_REFRESHES {
        return SCHEDULER_TICK;
    }
    let running: HashSet<&str> = in_flight.values().map(String::as_str).collect();
    let next_due = db
        .list_api_key_vars()
        .unwrap_or_default()
        .into_iter()
        .filter(|var| !running.contains(var.name.as_str()))
        .map(|var| next_due_ms(&var.config, &var.state))
        .min();
    let Some(next_due) = next_due else {
        return SCHEDULER_TICK;
    };
    if next_due <= now {
        // The caller normally dispatched this in the scan above. Keep a
        // positive fallback in case a concurrent edit made it ineligible.
        return MIN_SCHEDULER_WAIT;
    }
    let millis = (next_due - now) as u64;
    Duration::from_millis(millis)
        .min(SCHEDULER_TICK)
        .max(MIN_SCHEDULER_WAIT)
}

/// Check due work on startup, every minute, on configuration changes, and as
/// slots become available. Slow scripts do not delay independent refreshes.
pub fn start_worker(app: tauri::AppHandle) {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() {
        return;
    }
    tauri::async_runtime::spawn(async move {
        use tauri::Manager;
        // The caller starts this worker only after startup cache recovery and
        // live reconciliation have settled.
        let mut first = true;
        let mut tasks = JoinSet::new();
        let mut in_flight = HashMap::new();
        let mut startup_pending = HashSet::new();
        loop {
            let mut wait = SCHEDULER_TICK;
            if let Some(state) = app.try_state::<AppState>() {
                let db = state.db.clone();
                let scan_now = now_ms();
                let running_snapshot: HashMap<tokio::task::Id, String> = in_flight.clone();
                let task_count = tasks.len();
                let (due, computed_wait) = tauri::async_runtime::spawn_blocking(move || {
                    let due = due_vars(&db, scan_now);
                    let wait =
                        scheduler_wait_duration(&db, scan_now, &running_snapshot, task_count);
                    (due, wait)
                })
                .await
                .unwrap_or_else(|error| {
                    log::warn!("[ApiKeyVars] 调度扫描失败: {error}");
                    (Vec::new(), SCHEDULER_TICK)
                });
                if first {
                    startup_pending.extend(due.iter().map(|(name, _)| name.clone()));
                }
                spawn_due_refreshes(
                    &mut tasks,
                    &mut in_flight,
                    &mut startup_pending,
                    due,
                    |name, reason| {
                        let handle = app.clone();
                        async move {
                            let state = handle.state::<AppState>();
                            if let Err(e) =
                                refresh_due_var(&state, &name, reason, |outcome, was_failing| {
                                    notify_refresh(&handle, outcome, was_failing)
                                })
                                .await
                            {
                                log::warn!("[ApiKeyVars] {name} 刷新出错: {e}");
                            }
                        }
                    },
                );
                wait = if tasks.len() >= MAX_CONCURRENT_REFRESHES {
                    SCHEDULER_TICK
                } else {
                    computed_wait
                };
            }
            first = false;
            tokio::select! {
                finished = tasks.join_next_with_id(), if !tasks.is_empty() => {
                    match finished {
                        Some(Ok((id, ()))) => { in_flight.remove(&id); }
                        Some(Err(error)) => {
                            let name = in_flight.remove(&error.id()).unwrap_or_default();
                            log::warn!("[ApiKeyVars] {name} 刷新任务异常: {error}");
                        }
                        None => {}
                    }
                }
                _ = tokio::time::sleep(wait) => {}
                _ = scheduler_notify().notified() => {}
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::json;
    use tempfile::tempdir;

    use crate::app_config::MultiAppConfig;
    use crate::provider::Provider;

    use super::*;

    struct TestHomeGuard {
        previous_test_home: Option<std::ffi::OsString>,
    }

    impl TestHomeGuard {
        fn set(path: &std::path::Path) -> Self {
            let previous_test_home = std::env::var_os("CC_SWITCH_TEST_HOME");
            std::env::set_var("CC_SWITCH_TEST_HOME", path);
            Self { previous_test_home }
        }
    }

    impl Drop for TestHomeGuard {
        fn drop(&mut self) {
            match self.previous_test_home.take() {
                Some(value) => std::env::set_var("CC_SWITCH_TEST_HOME", value),
                None => std::env::remove_var("CC_SWITCH_TEST_HOME"),
            }
        }
    }

    #[test]
    fn automatic_refresh_uses_configured_extra_attempts_only() {
        let cfg = ApiKeyRefreshConfig {
            retry_count: 2,
            ..Default::default()
        };
        assert_eq!(
            extra_attempts_for_refresh(&cfg, RefreshReason::Scheduled),
            2
        );
        assert_eq!(extra_attempts_for_refresh(&cfg, RefreshReason::Startup), 2);
        assert_eq!(extra_attempts_for_refresh(&cfg, RefreshReason::Retry), 2);
        assert_eq!(
            extra_attempts_for_refresh(&cfg, RefreshReason::Unauthorized),
            2
        );
        assert_eq!(extra_attempts_for_refresh(&cfg, RefreshReason::Manual), 0);
        assert_eq!(extra_attempts_for_refresh(&cfg, RefreshReason::Switch), 0);
        assert_eq!(extra_attempts_for_refresh(&cfg, RefreshReason::Test), 0);
        assert_eq!(
            extra_attempts_for_refresh(
                &ApiKeyRefreshConfig {
                    retry_count: 99,
                    ..Default::default()
                },
                RefreshReason::Scheduled,
            ),
            runner::MAX_RETRY_COUNT
        );
    }

    #[tokio::test]
    async fn automatic_retry_stops_after_success_or_the_configured_limit() -> Result<(), AppError> {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let state = AppState::new(Arc::new(Database::memory()?));
        let config = ApiKeyRefreshConfig {
            enabled: true,
            retry_count: 2,
            ..Default::default()
        };
        state
            .db
            .upsert_api_key_var(None, "RETRY_COUNT_SUCCESS", &config)?;
        let record = state
            .db
            .get_api_key_var("RETRY_COUNT_SUCCESS")?
            .expect("saved variable");
        let calls = Arc::new(AtomicUsize::new(0));
        let success_calls = calls.clone();
        let result = execute_with_retries(&state, &record, RefreshReason::Scheduled, move || {
            let call = success_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(if call == 0 {
                Err(RunFailure {
                    permanent: false,
                    error: "temporary failure".to_string(),
                })
            } else {
                Ok(ScriptRun {
                    output: runner::RefreshOutput {
                        api_key: "retry-success-key".to_string(),
                        expires_at: None,
                        refresh_after: None,
                        message: None,
                    },
                    resolved_file: "index.mjs".to_string(),
                })
            })
        })
        .await;
        assert!(result.is_ok());
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        state
            .db
            .upsert_api_key_var(None, "RETRY_COUNT_EXHAUSTED", &config)?;
        let record = state
            .db
            .get_api_key_var("RETRY_COUNT_EXHAUSTED")?
            .expect("saved variable");
        let calls = Arc::new(AtomicUsize::new(0));
        let failure_calls = calls.clone();
        let result = execute_with_retries(&state, &record, RefreshReason::Scheduled, move || {
            failure_calls.fetch_add(1, Ordering::SeqCst);
            std::future::ready(Err(RunFailure {
                permanent: false,
                error: "temporary failure".to_string(),
            }))
        })
        .await;
        assert!(result.is_err());
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        Ok(())
    }

    #[tokio::test]
    async fn scheduled_refreshes_run_independently_and_deduplicate_in_flight_names() {
        let mut tasks = JoinSet::new();
        let mut in_flight = HashMap::new();
        let mut startup_pending = HashSet::from(["slow".to_string(), "fast".to_string()]);
        let gate = Arc::new(Notify::new());
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let refresh = |name: String, reason| {
            let started = started.clone();
            let gate = gate.clone();
            async move {
                started.send((name.clone(), reason)).unwrap();
                if name == "slow" {
                    gate.notified().await;
                }
            }
        };
        let due = vec![
            ("slow".to_string(), RefreshReason::Scheduled),
            ("fast".to_string(), RefreshReason::Scheduled),
        ];
        spawn_due_refreshes(
            &mut tasks,
            &mut in_flight,
            &mut startup_pending,
            due.clone(),
            &refresh,
        );
        spawn_due_refreshes(
            &mut tasks,
            &mut in_flight,
            &mut startup_pending,
            due,
            &refresh,
        );
        let mut names = HashSet::new();
        for _ in 0..2 {
            let (name, reason) = tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .expect("a slow refresh must not block the independent one")
                .unwrap();
            names.insert(name);
            assert_eq!(reason, RefreshReason::Startup);
        }
        assert_eq!(
            names,
            HashSet::from(["slow".to_string(), "fast".to_string()])
        );
        assert_eq!(tasks.len(), 2);
        assert!(
            observed.try_recv().is_err(),
            "same-name work was dispatched twice"
        );
        gate.notify_one();
        while tasks.join_next().await.is_some() {}
    }

    #[tokio::test]
    async fn scheduled_refreshes_limit_processes_and_refill_without_waiting_for_slow_work() {
        let mut tasks = JoinSet::new();
        let mut in_flight = HashMap::new();
        let due: Vec<_> = (0..MAX_CONCURRENT_REFRESHES + 1)
            .map(|index| (format!("job-{index}"), RefreshReason::Scheduled))
            .collect();
        let mut startup_pending = due.iter().map(|(name, _)| name.clone()).collect();
        let gate = Arc::new(Notify::new());
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let refresh = |name: String, reason| {
            let started = started.clone();
            let gate = gate.clone();
            async move {
                started.send((name.clone(), reason)).unwrap();
                if name == "job-0" {
                    gate.notified().await;
                }
            }
        };
        spawn_due_refreshes(
            &mut tasks,
            &mut in_flight,
            &mut startup_pending,
            due.clone(),
            &refresh,
        );
        assert_eq!(tasks.len(), MAX_CONCURRENT_REFRESHES);
        for _ in 0..MAX_CONCURRENT_REFRESHES {
            tokio::time::timeout(Duration::from_secs(5), observed.recv())
                .await
                .unwrap()
                .unwrap();
        }
        assert!(observed.try_recv().is_err(), "capacity limit was exceeded");
        let (completed, ()) =
            tokio::time::timeout(Duration::from_secs(5), tasks.join_next_with_id())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        in_flight.remove(&completed);
        spawn_due_refreshes(
            &mut tasks,
            &mut in_flight,
            &mut startup_pending,
            vec![due[MAX_CONCURRENT_REFRESHES].clone()],
            &refresh,
        );
        let (name, reason) = tokio::time::timeout(Duration::from_secs(5), observed.recv())
            .await
            .expect("free capacity must be reused before the slow task completes")
            .unwrap();
        assert_eq!(name, format!("job-{MAX_CONCURRENT_REFRESHES}"));
        assert_eq!(reason, RefreshReason::Startup);
        gate.notify_one();
        while tasks.join_next().await.is_some() {}
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn scheduler_waits_for_nearest_idle_due_and_never_spins_on_in_flight_work() {
        let db = Database::memory().unwrap();
        let config = ApiKeyRefreshConfig {
            enabled: true,
            lead_time_secs: Some(10),
            ..Default::default()
        };
        const NAME: &str = "SCHEDULER_NEAREST_DUE";
        const SUCCESS: i64 = 1_000_000;
        db.upsert_api_key_var(None, NAME, &config).unwrap();
        db.update_api_key_var_result(
            NAME,
            Some("scheduler-key"),
            &ApiKeyRefreshState {
                last_success_at: Some(SUCCESS),
                expires_at: Some(SUCCESS + 40_000),
                ..Default::default()
            },
        )
        .unwrap();

        let mut tasks = JoinSet::new();
        let mut in_flight = HashMap::new();
        assert_eq!(
            scheduler_wait_duration(&db, SUCCESS, &in_flight, tasks.len()),
            Duration::from_secs(30),
            "the worker should wake at the short key's actual due time"
        );

        let id = tasks
            .spawn(async { std::future::pending::<()>().await })
            .id();
        in_flight.insert(id, NAME.to_string());
        assert_eq!(
            scheduler_wait_duration(&db, SUCCESS, &in_flight, tasks.len()),
            SCHEDULER_TICK,
            "running work must wait for task completion instead of a zero-duration loop"
        );
        tasks.abort_all();
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn scheduler_dispatches_a_variable_when_its_nearest_due_time_arrives() {
        let db = Database::memory().unwrap();
        let config = ApiKeyRefreshConfig {
            enabled: true,
            lead_time_secs: Some(10),
            ..Default::default()
        };
        const NAME: &str = "SCHEDULER_DUE_DISPATCH";
        const SUCCESS: i64 = 2_000_000;
        db.upsert_api_key_var(None, NAME, &config).unwrap();
        db.update_api_key_var_result(
            NAME,
            Some("scheduler-dispatch-key"),
            &ApiKeyRefreshState {
                last_success_at: Some(SUCCESS),
                expires_at: Some(SUCCESS + 40_000),
                ..Default::default()
            },
        )
        .unwrap();
        let due_at = SUCCESS + 30_000;
        assert_eq!(
            scheduler_wait_duration(&db, SUCCESS, &HashMap::new(), 0),
            Duration::from_millis((due_at - SUCCESS) as u64)
        );

        let mut tasks = JoinSet::new();
        let mut in_flight = HashMap::new();
        let mut startup_pending = HashSet::new();
        let (started, mut observed) = tokio::sync::mpsc::unbounded_channel();
        let refresh = |name: String, reason| {
            let started = started.clone();
            async move { started.send((name, reason)).unwrap() }
        };
        spawn_due_refreshes(
            &mut tasks,
            &mut in_flight,
            &mut startup_pending,
            due_vars(&db, due_at),
            refresh,
        );
        assert_eq!(
            observed.recv().await,
            Some((NAME.to_string(), RefreshReason::Scheduled))
        );
        while tasks.join_next().await.is_some() {}
    }

    #[test]
    #[serial_test::serial]
    fn script_messages_are_redacted_before_storage_and_view_serialization() {
        let home = tempdir().unwrap();
        let _home_guard = TestHomeGuard::set(home.path());
        let db = Arc::new(Database::memory().unwrap());
        let state = AppState::new(db.clone());
        let name = "MESSAGE_REDACTION_REGRESSION";
        let secret = "regression-message-secret";
        db.upsert_api_key_var(
            None,
            name,
            &ApiKeyRefreshConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        let outcome = commit_result(
            &state,
            name,
            Ok(ScriptRun {
                output: runner::RefreshOutput {
                    api_key: secret.to_string(),
                    message: Some(format!("fetched {secret}")),
                    expires_at: None,
                    refresh_after: None,
                },
                resolved_file: "index.mjs".to_string(),
            }),
        )
        .unwrap();
        assert_eq!(outcome.message.as_deref(), Some("fetched [REDACTED]"));
        assert_eq!(
            db.get_api_key_var(name)
                .unwrap()
                .unwrap()
                .state
                .last_message
                .as_deref(),
            Some("fetched [REDACTED]")
        );
        let legacy = ApiKeyRefreshState {
            last_message: Some(format!("legacy {secret}")),
            ..Default::default()
        };
        db.update_api_key_var_result(name, None, &legacy).unwrap();
        let json = serde_json::to_string(&list_views(&db).unwrap()).unwrap();
        assert!(!json.contains(secret), "{json}");
        assert!(json.contains("legacy [REDACTED]"), "{json}");
    }

    #[test]
    #[serial_test::serial]
    fn changing_scripts_keeps_unexpired_cached_value_available_after_failure() {
        let home = tempdir().unwrap();
        let _home_guard = TestHomeGuard::set(home.path());
        let db = Arc::new(Database::memory().unwrap());
        let state = AppState::new(db.clone());
        let name = "SCRIPT_CHANGE_FALLBACK_REGRESSION";
        let mut cfg = ApiKeyRefreshConfig {
            enabled: true,
            ..Default::default()
        };
        db.upsert_api_key_var(None, name, &cfg).unwrap();
        db.update_api_key_var_result(
            name,
            Some("cached-fallback-value"),
            &ApiKeyRefreshState {
                last_success_at: Some(now_ms()),
                expires_at: Some(now_ms() + 3_600_000),
                ..Default::default()
            },
        )
        .unwrap();
        cfg.script_dir = "replacement-script".to_string();
        db.upsert_api_key_var(Some(name), name, &cfg).unwrap();
        let outcome = commit_result(
            &state,
            name,
            Err(RunFailure {
                permanent: false,
                error: "temporary failure".to_string(),
            }),
        )
        .unwrap();
        assert!(!outcome.success);
        assert!(
            !outcome.value_expired,
            "schedule invalidation must not expire a valid key"
        );
        ensure_provider_switchable(
            &db,
            &AppType::Claude,
            &json!({"env": {"ANTHROPIC_AUTH_TOKEN": format!("{{{{{name}}}}}")}}),
        )
        .unwrap();
    }

    #[test]
    #[serial_test::serial]
    fn success_and_legacy_messages_redact_older_retained_values() {
        let home = tempdir().unwrap();
        let _home_guard = TestHomeGuard::set(home.path());
        let db = Arc::new(Database::memory().unwrap());
        let state = AppState::new(db.clone());
        let name = "HISTORICAL_MESSAGE_REDACTION";
        let oldest = "older-retained-credential";
        db.upsert_api_key_var(
            None,
            name,
            &ApiKeyRefreshConfig {
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        let success = |value: &str, message| {
            Ok(ScriptRun {
                output: runner::RefreshOutput {
                    api_key: value.to_string(),
                    message,
                    expires_at: None,
                    refresh_after: None,
                },
                resolved_file: "index.mjs".to_string(),
            })
        };
        commit_result(&state, name, success(oldest, None)).unwrap();
        commit_result(&state, name, success("second-retained-credential", None)).unwrap();
        let outcome = commit_result(
            &state,
            name,
            success(
                "third-current-credential",
                Some(format!("previous {oldest}")),
            ),
        )
        .unwrap();
        assert_eq!(outcome.message.as_deref(), Some("previous [REDACTED]"));
        db.update_api_key_var_result(
            name,
            None,
            &ApiKeyRefreshState {
                last_message: Some(format!("legacy {oldest}")),
                ..Default::default()
            },
        )
        .unwrap();
        let view = serde_json::to_string(&list_views(&db).unwrap()).unwrap();
        assert!(!view.contains(oldest), "{view}");
        assert!(view.contains("legacy [REDACTED]"), "{view}");
    }

    #[test]
    fn name_validation_errors_are_localized() {
        assert!(validate_name("GOOD_NAME").is_ok());
        let e = validate_name("bad").unwrap_err();
        assert!(matches!(
            e,
            AppError::Localized {
                key: "api_key_vars.name_invalid",
                ..
            }
        ));
    }

    #[test]
    #[serial_test::serial]
    fn due_vars_respects_enabled_and_state() -> Result<(), AppError> {
        let db = Database::memory()?;
        let cfg = |enabled| ApiKeyRefreshConfig {
            enabled,
            script_dir: "/x".into(),
            timeout_secs: None,
            lead_time_secs: None,
            retry_count: 0,
        };
        db.upsert_api_key_var(None, "DUE_T_ON", &cfg(true))?;
        db.upsert_api_key_var(None, "DUE_T_OFF", &cfg(false))?;
        db.upsert_api_key_var(None, "DUE_T_FRESH", &cfg(true))?;
        let now = now_ms();
        db.update_api_key_var_result(
            "DUE_T_FRESH",
            Some("sk-fresh-value"),
            &ApiKeyRefreshState {
                last_success_at: Some(now),
                expires_at: Some(now + 3_600_000),
                ..Default::default()
            },
        )?;
        let due: Vec<String> = due_vars(&db, now).into_iter().map(|(n, _)| n).collect();
        assert_eq!(due, vec!["DUE_T_ON".to_string()]);
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn stale_script_results_do_not_commit_after_variable_changes() -> Result<(), AppError> {
        let state = AppState::new(Arc::new(Database::memory()?));
        let cfg = |enabled, script_dir: &str| ApiKeyRefreshConfig {
            enabled,
            script_dir: script_dir.into(),
            timeout_secs: None,
            lead_time_secs: None,
            retry_count: 0,
        };
        let success = |value: &str| -> Result<ScriptRun, RunFailure> {
            Ok(ScriptRun {
                output: runner::RefreshOutput {
                    api_key: value.into(),
                    expires_at: None,
                    refresh_after: None,
                    message: None,
                },
                resolved_file: "old-script.mjs".into(),
            })
        };
        let failure = || -> Result<ScriptRun, RunFailure> {
            Err(RunFailure {
                permanent: true,
                error: "old script failed".into(),
            })
        };
        const OLD_NAME: &str = "SERVICE_STALE_RESULT";
        const RENAMED_NAME: &str = "SERVICE_STALE_RENAMED";

        state
            .db
            .upsert_api_key_var(None, OLD_NAME, &cfg(true, "/old"))?;
        let before_edit = state.db.get_api_key_var(OLD_NAME)?.unwrap();
        state
            .db
            .upsert_api_key_var(Some(OLD_NAME), OLD_NAME, &cfg(false, "/new"))?;
        assert!(matches!(
            commit_result_for_snapshot(&state, before_edit, success("old-success"), None),
            Err(AppError::Conflict(_))
        ));
        let disabled = state.db.get_api_key_var(OLD_NAME)?.unwrap();
        assert_eq!(disabled.value, None);
        assert_eq!(disabled.state, ApiKeyRefreshState::default());
        assert_eq!(resolve::lookup(OLD_NAME).0, RefStatus::Disabled);

        let before_rename = state.db.get_api_key_var(OLD_NAME)?.unwrap();
        state
            .db
            .upsert_api_key_var(Some(OLD_NAME), RENAMED_NAME, &cfg(false, "/new"))?;
        assert!(matches!(
            commit_result_for_snapshot(&state, before_rename, failure(), None),
            Err(AppError::Conflict(_))
        ));
        let renamed = state.db.get_api_key_var(RENAMED_NAME)?.unwrap();
        assert_eq!(renamed.state, ApiKeyRefreshState::default());
        assert_eq!(resolve::lookup(RENAMED_NAME).0, RefStatus::Disabled);

        let before_delete = renamed;
        assert!(state.db.delete_api_key_var(RENAMED_NAME)?);
        state
            .db
            .upsert_api_key_var(None, RENAMED_NAME, &cfg(true, "/replacement"))?;
        state.db.update_api_key_var_result(
            RENAMED_NAME,
            Some("replacement-value"),
            &ApiKeyRefreshState::default(),
        )?;
        assert!(matches!(
            commit_result_for_snapshot(&state, before_delete, failure(), None),
            Err(AppError::Conflict(_))
        ));
        let replacement = state.db.get_api_key_var(RENAMED_NAME)?.unwrap();
        assert_eq!(replacement.value.as_deref(), Some("replacement-value"));
        assert_eq!(replacement.state, ApiKeyRefreshState::default());
        assert_eq!(
            resolve::lookup(RENAMED_NAME),
            (RefStatus::Ok, Some("replacement-value".into()))
        );
        resolve::cache_remove(RENAMED_NAME);
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn running_script_result_is_discarded_after_configuration_change() -> Result<(), AppError>
    {
        let script_dir = tempdir().map_err(|error| AppError::Message(error.to_string()))?;
        std::fs::write(
            script_dir.path().join("index.mjs"),
            r#"import { existsSync, writeFileSync } from "node:fs";
writeFileSync("started", "");
const deadline = Date.now() + 4500;
while (!existsSync("continue")) {
  if (Date.now() > deadline) process.exit(2);
  await new Promise(resolve => setTimeout(resolve, 10));
}
process.stdout.write(JSON.stringify({ apiKey: "old-script-key" }));"#,
        )
        .map_err(|error| AppError::Io {
            path: script_dir.path().join("index.mjs").display().to_string(),
            source: error,
        })?;

        let state = AppState::new(Arc::new(Database::memory()?));
        let initial = ApiKeyRefreshConfig {
            enabled: true,
            script_dir: script_dir.path().display().to_string(),
            timeout_secs: Some(5),
            lead_time_secs: None,
            retry_count: 0,
        };
        state
            .db
            .upsert_api_key_var(None, "RUNNING_SCRIPT_STALE", &initial)?;
        let expected = state.db.get_api_key_var("RUNNING_SCRIPT_STALE")?.unwrap();
        let running = expected.clone();
        let task = tokio::spawn(async move { execute(&running, RefreshReason::Manual).await });
        let started = script_dir.path().join("started");
        tokio::time::timeout(Duration::from_secs(5), async {
            while !started.exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("Node script did not create its started marker");

        let changed = ApiKeyRefreshConfig {
            enabled: false,
            script_dir: "/new-script".into(),
            timeout_secs: None,
            lead_time_secs: None,
            retry_count: 0,
        };
        state.db.upsert_api_key_var(
            Some("RUNNING_SCRIPT_STALE"),
            "RUNNING_SCRIPT_STALE",
            &changed,
        )?;
        std::fs::write(script_dir.path().join("continue"), "go").map_err(|error| AppError::Io {
            path: script_dir.path().join("continue").display().to_string(),
            source: error,
        })?;
        let result = tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("Node script did not finish after its continue marker")
            .expect("Node task panicked")
            .expect("Node script must succeed before its stale result is rejected");
        assert_eq!(result.output.api_key, "old-script-key");
        assert!(matches!(
            commit_result_for_snapshot(&state, expected, Ok(result), None),
            Err(AppError::Conflict(_))
        ));
        let current = state.db.get_api_key_var("RUNNING_SCRIPT_STALE")?.unwrap();
        assert_eq!(current.config, changed);
        assert_eq!(current.value, None);
        assert_eq!(current.state, ApiKeyRefreshState::default());
        assert_eq!(
            resolve::lookup("RUNNING_SCRIPT_STALE").0,
            RefStatus::Disabled
        );
        resolve::cache_remove("RUNNING_SCRIPT_STALE");
        Ok(())
    }

    #[test]
    #[serial_test::serial]
    fn merged_refresh_retries_live_projection_after_same_value_refresh() -> Result<(), AppError> {
        let home = tempdir().map_err(|error| AppError::Message(error.to_string()))?;
        let _home_guard = TestHomeGuard::set(home.path());

        {
            let mut config = MultiAppConfig::default();
            config
                .get_manager_mut(&AppType::Claude)
                .unwrap()
                .providers
                .insert(
                    "merged-claude".into(),
                    Provider::with_id(
                        "merged-claude".into(),
                        "Merged Claude".into(),
                        json!({"env": {
                            "ANTHROPIC_AUTH_TOKEN": "{{MERGED_REFRESH_KEY}}",
                            "ANTHROPIC_BASE_URL": "https://relay.example"
                        }}),
                        None,
                    ),
                );
            let db = Arc::new(Database::memory()?);
            db.migrate_from_json(&config)?;
            db.set_current_provider(&AppType::Claude, "merged-claude")?;
            let state = AppState::new(db);
            let cfg = ApiKeyRefreshConfig {
                enabled: true,
                script_dir: String::new(),
                timeout_secs: None,
                lead_time_secs: None,
                retry_count: 0,
            };
            state
                .db
                .upsert_api_key_var(None, "MERGED_REFRESH_KEY", &cfg)?;

            let live_path = crate::config::get_claude_settings_path();
            assert!(
                live_path.starts_with(home.path()),
                "Claude settings override points outside isolated test home: {}",
                live_path.display()
            );
            std::fs::create_dir_all(&live_path).map_err(|error| AppError::IoContext {
                context: "prepare broken isolated Claude live path".into(),
                source: error,
            })?;
            let first = commit_result_for_snapshot(
                &state,
                state.db.get_api_key_var("MERGED_REFRESH_KEY")?.unwrap(),
                Ok(ScriptRun {
                    output: runner::RefreshOutput {
                        api_key: "same-value".into(),
                        expires_at: None,
                        refresh_after: None,
                        message: None,
                    },
                    resolved_file: "first.mjs".into(),
                }),
                Some(RefreshReason::Manual),
            )?;
            assert!(first.success);
            assert!(first.updated_providers.is_empty());
            assert!(!first.live_errors.is_empty());

            std::fs::remove_dir_all(&live_path).map_err(|error| AppError::IoContext {
                context: "repair isolated Claude live path".into(),
                source: error,
            })?;
            let merged = merged_refresh_outcome(&state, "MERGED_REFRESH_KEY")?;
            assert!(merged.success);
            assert_eq!(merged.updated_providers.len(), 1, "{merged:?}");
            assert!(merged.live_errors.is_empty(), "{merged:?}");
            let live = std::fs::read_to_string(&live_path).map_err(|error| AppError::Io {
                path: live_path.display().to_string(),
                source: error,
            })?;
            assert!(live.contains("same-value"), "{live}");
            resolve::cache_remove("MERGED_REFRESH_KEY");
            Ok(())
        }
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn refresh_before_switch_skips_official_and_prefixes_warning() -> Result<(), AppError> {
        let dir = tempdir().map_err(|error| AppError::Message(error.to_string()))?;
        let script_dir = dir.path().join("failing-script");
        std::fs::create_dir_all(&script_dir).map_err(|error| AppError::Io {
            path: script_dir.display().to_string(),
            source: error,
        })?;
        std::fs::write(script_dir.join("index.mjs"), "process.exit(1);\n").map_err(|error| {
            AppError::Io {
                path: script_dir.join("index.mjs").display().to_string(),
                source: error,
            }
        })?;

        let db = Arc::new(Database::memory()?);
        let state = AppState::new(db);
        let var = "SWITCH_WARN_KEY";
        let cfg = ApiKeyRefreshConfig {
            enabled: true,
            script_dir: script_dir.to_string_lossy().into_owned(),
            timeout_secs: Some(5),
            lead_time_secs: Some(600),
            retry_count: 0,
        };
        state.db.upsert_api_key_var(None, var, &cfg)?;
        let now = now_ms();
        let expiring = now + 120_000;
        state.db.update_api_key_var_result(
            var,
            Some("still-valid-key"),
            &ApiKeyRefreshState {
                expires_at: Some(expiring),
                last_success_at: Some(now - 900_000),
                ..Default::default()
            },
        )?;

        let mut official = crate::provider::Provider::with_id(
            "official-kimi".into(),
            "Official Kimi".into(),
            json!({
                "provider": {
                    "type": "kimi",
                    "base_url": "https://api.kimi.com/coding/v1",
                    "api_key": "{{UNDEFINED_OFFICIAL_REF}}",
                    "oauth": {"storage": "file", "key": "oauth/kimi-code"}
                },
                "models": {}
            }),
            None,
        );
        official.category = Some("official".into());
        state.db.save_provider_from_user(&AppType::Kimi, &official)?;

        let expiring_provider = crate::provider::Provider::with_id(
            "warn-claude".into(),
            "Warn Claude".into(),
            json!({"env": {"ANTHROPIC_AUTH_TOKEN": format!("{{{{{var}}}}}")}}),
            None,
        );
        state
            .db
            .save_provider_from_user(&AppType::Claude, &expiring_provider)?;

        let app = tauri::test::mock_builder()
            .manage(state.clone())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .map_err(|error| AppError::Message(error.to_string()))?;

        assert_eq!(
            refresh_before_switch(app.handle(), &AppType::Kimi, "official-kimi").await?,
            None
        );

        let warning = refresh_before_switch(app.handle(), &AppType::Claude, "warn-claude")
            .await?
            .expect("expected warning when expiring key fails to refresh");
        assert!(
            warning.starts_with(SWITCH_REFRESH_FAILED_WARNING_PREFIX),
            "unexpected warning format: {warning}"
        );

        let expired_var = "SWITCH_EXPIRED_KEY";
        state.db.upsert_api_key_var(None, expired_var, &cfg)?;
        state.db.update_api_key_var_result(
            expired_var,
            Some("expired-key"),
            &ApiKeyRefreshState {
                expires_at: Some(now_ms() - 10_000),
                last_success_at: Some(now_ms() - 60_000),
                ..Default::default()
            },
        )?;
        let expired_provider = crate::provider::Provider::with_id(
            "expired-claude".into(),
            "Expired Claude".into(),
            json!({"env": {"ANTHROPIC_AUTH_TOKEN": format!("{{{{{expired_var}}}}}")}}),
            None,
        );
        state
            .db
            .save_provider_from_user(&AppType::Claude, &expired_provider)?;
        assert!(
            refresh_before_switch(app.handle(), &AppType::Claude, "expired-claude")
                .await
                .is_err()
        );

        resolve::cache_remove(var);
        resolve::cache_remove(expired_var);
        evict_var_lock(var);
        evict_var_lock(expired_var);
        Ok(())
    }

    #[tokio::test]
    #[serial_test::serial]
    async fn refresh_lock_shares_exact_outcome_and_evicts_on_delete_and_rename(
    ) -> Result<(), AppError> {
        let dir = tempdir().map_err(|error| AppError::Message(error.to_string()))?;
        let script_dir = dir.path().join("slow-fail");
        std::fs::create_dir_all(&script_dir).map_err(|error| AppError::Io {
            path: script_dir.display().to_string(),
            source: error,
        })?;
        std::fs::write(script_dir.join("index.mjs"), "process.exit(2);\n").map_err(|error| {
            AppError::Io {
                path: script_dir.join("index.mjs").display().to_string(),
                source: error,
            }
        })?;
        let db = Arc::new(Database::memory()?);
        let state = AppState::new(db);
        let cfg = ApiKeyRefreshConfig {
            enabled: true,
            script_dir: script_dir.to_string_lossy().into_owned(),
            timeout_secs: Some(5),
            lead_time_secs: None,
            retry_count: 0,
        };
        const NAME: &str = "LOCK_OUTCOME_KEY";
        const RENAMED: &str = "LOCK_OUTCOME_RENAMED";
        state.db.upsert_api_key_var(None, NAME, &cfg)?;

        let app = tauri::test::mock_builder()
            .manage(state.clone())
            .build(tauri::test::mock_context(tauri::test::noop_assets()))
            .map_err(|error| AppError::Message(error.to_string()))?;

        let (r1, r2) = tokio::join!(
            refresh_var_for(app.handle(), NAME, RefreshReason::Manual),
            refresh_var_for(app.handle(), NAME, RefreshReason::Manual),
        );
        let o1 = r1?;
        let o2 = r2?;
        assert!(!o1.success && !o2.success);
        assert_eq!(o1.reason, "manual");
        assert_eq!(o2.reason, "manual");
        assert!(!o1.has_value && !o2.has_value);
        assert!(o1.needs_attention && o2.needs_attention);
        assert_eq!(o1.error, o2.error);

        upsert(
            &state,
            &ApiKeyVarInput {
                name: RENAMED.into(),
                script_dir: cfg.script_dir.clone(),
                enabled: false,
                timeout_secs: cfg.timeout_secs,
                lead_time_secs: None,
                retry_count: 0,
            },
            Some(NAME),
        )?;
        assert!(!lock_map().lock().unwrap().contains_key(NAME));
        var_lock(RENAMED);
        delete(&state, RENAMED)?;
        assert!(!lock_map().lock().unwrap().contains_key(RENAMED));
        resolve::cache_remove(NAME);
        resolve::cache_remove(RENAMED);
        Ok(())
    }
}
