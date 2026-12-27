import React, { useEffect, useMemo, useRef, useState } from "react";
import { Copy, Eye, EyeOff } from "lucide-react";
import { useTranslation } from "react-i18next";
import { fieldClass } from "@/components/ui/input";
import { copyText } from "@/lib/clipboard";
import { toast } from "@/lib/toast";
import { cn } from "@/lib/utils";
import { REQUIRED_LABEL } from "./BasicFormFields";
import { useApiKeyVars } from "@/lib/query/apiKeyVars";
import { apiKeyRefStatus, parseApiKeyRef } from "@/lib/api/apiKeyVars";
import { FieldError, fieldErrorProps } from "./shared/FieldError";

interface ApiKeyInputProps {
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  disabled?: boolean;
  required?: boolean;
  label?: string;
  id?: string;
  /** 标签行右侧（「获取 API Key ↗」） */
  labelAside?: React.ReactNode;
  /** 输入框下方的说明文字 */
  hint?: React.ReactNode;
  /** 允许填写 `{{NAME}}` 引用 API Key 变量 */
  allowVarRef?: boolean;
  /** 输入框下方的红字 */
  error?: string;
}

const ApiKeyInput: React.FC<ApiKeyInputProps> = ({
  value,
  onChange,
  placeholder,
  disabled = false,
  required = false,
  label = "API Key",
  id = "apiKey",
  labelAside,
  hint,
  allowVarRef = false,
  error,
}) => {
  const { t } = useTranslation();
  const [showKey, setShowKey] = useState(false);
  const [focused, setFocused] = useState(false);
  const [activeIndex, setActiveIndex] = useState(0);
  const blurTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const { data: vars } = useApiKeyVars(allowVarRef);
  const refName = allowVarRef ? parseApiKeyRef(value) : null;
  const refInfo = allowVarRef ? apiKeyRefStatus(value, vars) : null;
  const trimmedValue = value.trim();
  const isVarSyntax =
    allowVarRef &&
    (Boolean(refName) ||
      value.trimStart().startsWith("{{") ||
      refInfo?.status === "malformed");

  useEffect(() => {
    return () => {
      if (blurTimerRef.current !== null) {
        clearTimeout(blurTimerRef.current);
      }
    };
  }, []);

  const handleCopy = async () => {
    try {
      await copyText(trimmedValue);
      toast.success(t("apiKeyInput.copied"));
    } catch {
      toast.error(t("apiKeyInput.copyFailed"));
    }
  };

  const suggestions = useMemo(() => {
    if (!allowVarRef || !vars?.length || refName) return [];
    const trimmed = value.trimStart();
    if (!trimmed.startsWith("{{")) return [];
    const prefix = trimmed.slice(2).replace(/\}+$/, "").toUpperCase();
    return vars.filter((v) => v.name.startsWith(prefix)).slice(0, 8);
  }, [allowVarRef, vars, value, refName]);

  const dropdownOpen = focused && suggestions.length > 0;
  const safeIndex =
    suggestions.length > 0 ? Math.min(activeIndex, suggestions.length - 1) : 0;
  const listboxId = `${id}-var-suggestions`;

  const selectSuggestion = (name: string) => {
    onChange(`{{${name}}}`);
    setActiveIndex(0);
    setFocused(false);
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!dropdownOpen || e.nativeEvent.isComposing) return;
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActiveIndex((prev) => (prev + 1) % suggestions.length);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActiveIndex(
        (prev) => (prev - 1 + suggestions.length) % suggestions.length,
      );
    } else if (e.key === "Enter") {
      e.preventDefault();
      selectSuggestion(suggestions[safeIndex].name);
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      setFocused(false);
    }
  };

  const statusLine = (() => {
    if (!refInfo) return null;
    const { name, status, variable } = refInfo;
    const expires = variable?.state.expiresAt
      ? new Date(variable.state.expiresAt).toLocaleString()
      : t("apiKeyVars.noExpiry");
    const ok = status === "ok";
    const text = ok
      ? t("apiKeyVars.refOk", {
          name,
          value: variable?.maskedValue ?? "",
          time: expires,
        })
      : t(`apiKeyVars.ref.${status}`, { name });
    return (
      <p
        className={cn("text-caption", ok ? "text-fg-2" : "text-danger-text")}
        data-testid="api-key-ref-status"
      >
        {text}
      </p>
    );
  })();

  return (
    <div className="space-y-2">
      <div className="flex items-center justify-between gap-2">
        <label
          htmlFor={id}
          className={cn(
            "block text-caption font-medium text-fg-1",
            required && REQUIRED_LABEL,
          )}
        >
          {label}
        </label>
        {/* 复制在前、获取链接在后：Key 为空时复制按钮消失，链接不跳位 */}
        <div className="flex items-center gap-3">
          {!disabled && trimmedValue && (
            <button
              type="button"
              onClick={handleCopy}
              className="flex items-center gap-1 text-caption text-fg-2 transition-colors hover:text-fg-1"
            >
              <Copy className="h-3.5 w-3.5" />
              {t("common.copy")}
            </button>
          )}
          {labelAside}
        </div>
      </div>
      <div className="relative">
        <input
          type={showKey || isVarSyntax ? "text" : "password"}
          id={id}
          value={value}
          onChange={(e) => {
            setActiveIndex(0);
            onChange(e.target.value);
          }}
          onFocus={() => {
            if (blurTimerRef.current !== null) {
              clearTimeout(blurTimerRef.current);
              blurTimerRef.current = null;
            }
            setFocused(true);
          }}
          onBlur={() => {
            if (blurTimerRef.current !== null) {
              clearTimeout(blurTimerRef.current);
            }
            blurTimerRef.current = setTimeout(() => {
              blurTimerRef.current = null;
              setFocused(false);
            }, 150);
          }}
          onKeyDown={handleKeyDown}
          placeholder={placeholder ?? t("apiKeyInput.placeholder")}
          disabled={disabled}
          role={allowVarRef ? "combobox" : undefined}
          aria-expanded={allowVarRef ? dropdownOpen : undefined}
          aria-autocomplete={allowVarRef ? "list" : undefined}
          aria-controls={allowVarRef && dropdownOpen ? listboxId : undefined}
          // 只标给读屏，不用原生 required：空 Key 由表单校验弹「仍要保存」确认，
          // 原生校验会抢先拦下提交
          aria-required={required || undefined}
          {...fieldErrorProps(id, error)}
          autoComplete="off"
          // 切成明文后手打 Key，macOS 会把首字母改成大写
          autoCorrect="off"
          autoCapitalize="off"
          spellCheck={false}
          className={cn(
            fieldClass,
            "h-8 pe-10",
            disabled && "border-border bg-subtle text-fg-3 opacity-100",
          )}
        />
        {!disabled && trimmedValue && !isVarSyntax && (
          <button
            type="button"
            onClick={() => setShowKey(!showKey)}
            className="absolute inset-y-0 end-0 flex items-center pe-3 text-fg-3 transition-colors hover:text-fg-1"
            aria-label={showKey ? t("apiKeyInput.hide") : t("apiKeyInput.show")}
          >
            {showKey ? <EyeOff size={16} /> : <Eye size={16} />}
          </button>
        )}
        {dropdownOpen && (
          <ul
            id={listboxId}
            role="listbox"
            className="absolute inset-x-0 top-full z-50 mt-1 max-h-48 overflow-auto rounded-control border border-border bg-surface py-1 shadow-v7-sm"
          >
            {suggestions.map((v, idx) => (
              <li key={v.name}>
                <button
                  type="button"
                  role="option"
                  tabIndex={-1}
                  aria-selected={idx === safeIndex}
                  className={cn(
                    "flex w-full items-center justify-between gap-2 px-3 py-1.5 text-start text-caption hover:bg-subtle",
                    idx === safeIndex && "bg-subtle",
                  )}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onMouseDown={(e) => {
                    e.preventDefault();
                    selectSuggestion(v.name);
                  }}
                  onClick={() => selectSuggestion(v.name)}
                >
                  <code className="font-mono text-fg-1">{`{{${v.name}}}`}</code>
                  <span className="text-fg-3">
                    {v.hasValue ? v.maskedValue : t("apiKeyVars.noValue")}
                  </span>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
      <FieldError field={id} message={error} />
      {statusLine}
      {allowVarRef && !value && !disabled && vars && vars.length > 0 && (
        <p className="text-caption text-fg-3">{t("apiKeyVars.inputHint")}</p>
      )}
      {hint && <p className="text-caption text-fg-2">{hint}</p>}
    </div>
  );
};

export default ApiKeyInput;
