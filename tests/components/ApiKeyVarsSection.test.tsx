import { readFileSync } from "node:fs";
import path from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import {
  fireEvent,
  render,
  screen,
  waitFor,
  within,
} from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ApiKeyVarsSection } from "@/components/settings/sections/ApiKeyVarsSection";
import type { SettingsFormState } from "@/hooks/useSettings";
import { toast } from "@/lib/toast";
import { server } from "../msw/server";

vi.mock("react-i18next", () => ({
  useTranslation: () => ({
    t: (key: string, options?: { error?: string; path?: string }) =>
      `${key}${options?.error ? `: ${options.error}` : ""}${options?.path ? `: ${options.path}` : ""}`,
  }),
}));
vi.mock("@/lib/toast", () => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));

const templateFiles = [
  "index.mjs",
  "config.mjs",
  "lib/provider.mjs",
  "lib/contract.mjs",
  "README.zh-CN.md",
  "README.md",
].map((file) => ({
  path: file,
  content: readFileSync(
    path.resolve("src-tauri/resources/api-key-var-template", file),
    "utf8",
  ),
}));

const downloadLabel = "apiKeyVars.template.download";
const guideLabel = "apiKeyVars.template.title";
let previewCalls = 0;

function renderSection() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
  const onAutoSave = vi.fn().mockResolvedValue(true);
  const result = render(
    <QueryClientProvider client={client}>
      <ApiKeyVarsSection
        settings={{} as SettingsFormState}
        onAutoSave={onAutoSave}
      />
    </QueryClientProvider>,
  );
  return { ...result, onAutoSave, user: userEvent.setup() };
}

beforeEach(() => {
  previewCalls = 0;
  server.use(
    http.post("http://tauri.local/list_api_key_vars", () =>
      HttpResponse.json([]),
    ),
    http.post("http://tauri.local/get_api_key_var_template", () => {
      previewCalls += 1;
      return HttpResponse.json(templateFiles);
    }),
  );
});

describe("API Key variable template UI and IPC", () => {
  it("loads the guide on demand and displays every complete template file", async () => {
    const { user } = renderSection();
    const headerButtons = screen.getAllByRole("button");
    expect(
      headerButtons.indexOf(
        screen.getByRole("button", { name: downloadLabel }),
      ),
    ).toBeLessThan(
      headerButtons.indexOf(
        screen.getByRole("button", { name: "apiKeyVars.add" }),
      ),
    );
    expect(screen.getByRole("button", { name: guideLabel })).toHaveAttribute(
      "aria-expanded",
      "false",
    );
    expect(previewCalls).toBe(0);
    await user.click(screen.getByRole("button", { name: guideLabel }));
    expect(
      await screen.findByRole("tab", { name: "index.mjs" }),
    ).toBeInTheDocument();
    for (const file of templateFiles) {
      await user.click(screen.getByRole("tab", { name: file.path }));
      expect(
        screen.getByRole("tabpanel").querySelector("code")?.textContent,
      ).toBe(file.content);
    }
    expect(previewCalls).toBe(1);
    await user.click(screen.getByRole("button", { name: guideLabel }));
    expect(screen.queryByRole("tab")).not.toBeInTheDocument();
  });

  it("downloads through the backend without arguments or configuration changes", async () => {
    let payload: unknown;
    server.use(
      http.post(
        "http://tauri.local/download_api_key_var_template",
        async ({ request }) => {
          payload = await request.json();
          return HttpResponse.json(
            "C:\\templates\\cc-switch-api-key-template.zip",
          );
        },
      ),
    );
    const { user, onAutoSave } = renderSection();
    await user.click(screen.getByRole("button", { name: downloadLabel }));
    await waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        "apiKeyVars.template.downloaded: C:\\templates\\cc-switch-api-key-template.zip",
      ),
    );
    expect(payload).toEqual({});
    expect(onAutoSave).not.toHaveBeenCalled();
    expect(previewCalls).toBe(0);
  });

  it("silently handles cancellation and allows another download", async () => {
    let calls = 0;
    server.use(
      http.post("http://tauri.local/download_api_key_var_template", () => {
        calls += 1;
        return HttpResponse.json(null);
      }),
    );
    const { user } = renderSection();
    const button = screen.getByRole("button", { name: downloadLabel });
    await user.click(button);
    await waitFor(() => expect(button).toBeEnabled());
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.error).not.toHaveBeenCalled();
    await user.click(button);
    await waitFor(() => expect(calls).toBe(2));
    await waitFor(() => expect(button).toBeEnabled());
  });

  it("blocks duplicate clicks and restores the button after a save failure", async () => {
    let calls = 0;
    let release!: () => void;
    const pending = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.use(
      http.post(
        "http://tauri.local/download_api_key_var_template",
        async () => {
          calls += 1;
          await pending;
          return new HttpResponse("disk is full", { status: 500 });
        },
      ),
    );
    renderSection();
    const button = screen.getByRole("button", { name: downloadLabel });
    fireEvent.click(button);
    fireEvent.click(button);
    await waitFor(() => expect(calls).toBe(1));
    expect(button).toBeDisabled();
    release();
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        "apiKeyVars.template.downloadFailed: disk is full",
      ),
    );
    expect(button).toBeEnabled();
  });

  it("retries a failed preview and keeps downloads available", async () => {
    let calls = 0;
    server.use(
      http.post("http://tauri.local/get_api_key_var_template", () => {
        calls += 1;
        return calls === 1
          ? new HttpResponse("preview unavailable", { status: 500 })
          : HttpResponse.json(templateFiles);
      }),
    );
    const { user } = renderSection();
    await user.click(screen.getByRole("button", { name: guideLabel }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "preview unavailable",
    );
    expect(screen.getByRole("button", { name: downloadLabel })).toBeEnabled();
    await user.click(
      screen.getByRole("button", { name: "apiKeyVars.template.retry" }),
    );
    expect(
      await screen.findByRole("tab", { name: "index.mjs" }),
    ).toBeInTheDocument();
    expect(calls).toBe(2);
  });

  it("opens the same guide above the variable dialog and preserves the form", async () => {
    const { user } = renderSection();
    await user.click(screen.getByRole("button", { name: "apiKeyVars.add" }));
    const nameInput = screen.getByPlaceholderText("MY_KEY");
    await user.type(nameInput, "EXAMPLE_KEY");
    await user.click(
      screen.getByRole("button", { name: "apiKeyVars.template.openGuide" }),
    );
    const guideDialog = screen.getByRole("dialog", { name: guideLabel });
    expect(
      await within(guideDialog).findByRole("tab", { name: "index.mjs" }),
    ).toBeInTheDocument();
    expect(
      within(guideDialog).getByRole("button", { name: downloadLabel }),
    ).toBeEnabled();
    await user.click(
      within(guideDialog).getByRole("button", { name: "common.close" }),
    );
    expect(
      screen.getByRole("dialog", { name: "apiKeyVars.addTitle" }),
    ).toBeInTheDocument();
    expect(screen.getByPlaceholderText("MY_KEY")).toHaveValue("EXAMPLE_KEY");
    expect(previewCalls).toBe(1);
  });

  it("validates and saves the configured scheduled retry count", async () => {
    let savedInput: Record<string, unknown> | undefined;
    server.use(
      http.post("http://tauri.local/resolve_api_key_var_script", () =>
        HttpResponse.json({
          dir: "C:/scripts/refresh",
          path: "C:/scripts/refresh/index.mjs",
          file: "index.mjs",
          ignoredIndexJs: false,
        }),
      ),
      http.post(
        "http://tauri.local/upsert_api_key_var",
        async ({ request }) => {
          savedInput = (
            (await request.json()) as { input: Record<string, unknown> }
          ).input;
          return HttpResponse.json({
            name: "MY_KEY",
            enabled: true,
            scriptDir: "C:/scripts/refresh",
            hasValue: false,
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          });
        },
      ),
      http.post("http://tauri.local/refresh_api_key_var", () =>
        HttpResponse.json({
          success: true,
          name: "MY_KEY",
          needsAttention: false,
          valueExpired: false,
          updatedProviders: [],
          liveErrors: [],
        }),
      ),
    );
    const { user } = renderSection();
    await user.click(screen.getByRole("button", { name: "apiKeyVars.add" }));
    await user.type(screen.getByPlaceholderText("MY_KEY"), "MY_KEY");
    await user.type(
      screen.getByPlaceholderText("apiKeyVars.scriptDirPlaceholder"),
      "C:/scripts/refresh",
    );
    const retries = screen.getByLabelText("apiKeyVars.retryCount");
    await user.clear(retries);
    await user.type(retries, "6");
    expect(screen.getByRole("button", { name: "common.save" })).toBeDisabled();
    await user.clear(retries);
    await user.type(retries, "3");
    await user.click(screen.getByRole("button", { name: "common.save" }));
    await user.click(
      screen.getByRole("button", { name: "apiKeyVars.securityConfirm" }),
    );

    await waitFor(() =>
      expect(savedInput).toMatchObject({
        name: "MY_KEY",
        retryCount: 3,
      }),
    );
  });

  it("shows zero scheduled retries when editing a legacy variable", async () => {
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([
          {
            name: "LEGACY_KEY",
            enabled: true,
            scriptDir: "C:/scripts/refresh",
            hasValue: true,
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
        ]),
      ),
      http.post("http://tauri.local/resolve_api_key_var_script", () =>
        HttpResponse.json({
          dir: "C:/scripts/refresh",
          path: "C:/scripts/refresh/index.mjs",
          file: "index.mjs",
          ignoredIndexJs: false,
        }),
      ),
    );
    const { user } = renderSection();
    await user.click(
      await screen.findByRole("button", { name: "common.edit" }),
    );
    expect(screen.getByLabelText("apiKeyVars.retryCount")).toHaveValue(0);
  });

  it("disables both save and test when numeric fields are out of range", async () => {
    server.use(
      http.post("http://tauri.local/resolve_api_key_var_script", () =>
        HttpResponse.json({
          dir: "C:/scripts/refresh",
          path: "C:/scripts/refresh/index.mjs",
          file: "index.mjs",
          ignoredIndexJs: false,
        }),
      ),
    );
    const { user } = renderSection();
    await user.click(screen.getByRole("button", { name: "apiKeyVars.add" }));
    await user.type(screen.getByPlaceholderText("MY_KEY"), "RANGE_KEY");
    await user.type(
      screen.getByPlaceholderText("apiKeyVars.scriptDirPlaceholder"),
      "C:/scripts/refresh",
    );
    const saveBtn = screen.getByRole("button", { name: "common.save" });
    const testBtn = screen.getByRole("button", { name: "apiKeyVars.test" });
    await waitFor(() => expect(testBtn).toBeEnabled());

    const timeout = screen.getByLabelText("apiKeyVars.timeout");
    await user.type(timeout, "3");
    expect(saveBtn).toBeDisabled();
    expect(testBtn).toBeDisabled();
    expect(screen.getByText("apiKeyVars.timeoutInvalid")).toBeInTheDocument();
    await user.clear(timeout);

    const lead = screen.getByLabelText("apiKeyVars.leadTime");
    await user.type(lead, "-1");
    expect(saveBtn).toBeDisabled();
    expect(testBtn).toBeDisabled();
    expect(screen.getByText("apiKeyVars.leadTimeInvalid")).toBeInTheDocument();
    await user.clear(lead);

    const retries = screen.getByLabelText("apiKeyVars.retryCount");
    await user.clear(retries);
    await user.type(retries, "256");
    expect(saveBtn).toBeDisabled();
    expect(testBtn).toBeDisabled();
    expect(
      screen.getByText("apiKeyVars.retryCountInvalid"),
    ).toBeInTheDocument();
  });

  it("shows refreshFailed directly when a manual refresh returns failure", async () => {
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([
          {
            name: "MANUAL_FAIL",
            enabled: true,
            scriptDir: "C:/scripts/fail",
            hasValue: false,
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
        ]),
      ),
      http.post("http://tauri.local/refresh_api_key_var", () =>
        HttpResponse.json({
          success: false,
          name: "MANUAL_FAIL",
          error: "boom",
          reason: "manual",
          hasValue: false,
          needsAttention: false,
          valueExpired: true,
          updatedProviders: [],
          liveErrors: [],
        }),
      ),
    );
    const { user } = renderSection();
    await user.click(
      await screen.findByRole("button", { name: "apiKeyVars.refreshNow" }),
    );
    await waitFor(() =>
      expect(toast.error).toHaveBeenCalledWith(
        "apiKeyVars.refreshFailed: boom",
      ),
    );
  });

  it("reverts nodePath when saving fails and tracks concurrent refreshes independently", async () => {
    let releaseA!: () => void;
    let releaseB!: () => void;
    const gateA = new Promise<void>((resolve) => {
      releaseA = resolve;
    });
    const gateB = new Promise<void>((resolve) => {
      releaseB = resolve;
    });
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([
          {
            name: "VAR_A",
            enabled: true,
            scriptDir: "C:/scripts/a",
            hasValue: true,
            maskedValue: "sk-a…1111",
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
          {
            name: "VAR_B",
            enabled: true,
            scriptDir: "C:/scripts/b",
            hasValue: true,
            maskedValue: "sk-b…2222",
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
        ]),
      ),
      http.post(
        "http://tauri.local/refresh_api_key_var",
        async ({ request }) => {
          const { name } = (await request.json()) as { name: string };
          await (name === "VAR_A" ? gateA : gateB);
          return HttpResponse.json({
            success: true,
            name,
            maskedValue: "sk-ok…9999",
            hasValue: true,
            reason: "manual",
            needsAttention: false,
            valueExpired: false,
            updatedProviders: [],
            liveErrors: [],
          });
        },
      ),
    );

    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const onAutoSave = vi.fn().mockResolvedValue(false);
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={client}>
        <ApiKeyVarsSection
          settings={
            { apiKeyRefreshNodePath: "/good/node" } as SettingsFormState
          }
          onAutoSave={onAutoSave}
        />
      </QueryClientProvider>,
    );

    const nodeInput = screen.getByPlaceholderText(
      "apiKeyVars.nodePathPlaceholder",
    );
    await user.clear(nodeInput);
    await user.type(nodeInput, "/bad/node");
    await user.tab();
    await waitFor(() => expect(nodeInput).toHaveValue("/good/node"));

    const refreshButtons = await screen.findAllByRole("button", {
      name: "apiKeyVars.refreshNow",
    });
    fireEvent.click(refreshButtons[0]);
    fireEvent.click(refreshButtons[1]);
    expect(refreshButtons[0]).toBeDisabled();
    expect(refreshButtons[1]).toBeDisabled();
    releaseA();
    await waitFor(() => expect(refreshButtons[0]).toBeEnabled());
    expect(refreshButtons[1]).toBeDisabled();
    releaseB();
    await waitFor(() => expect(refreshButtons[1]).toBeEnabled());
  });
});
