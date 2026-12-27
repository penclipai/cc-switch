import { useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { ApiKeySection } from "@/components/providers/forms/shared/ApiKeySection";
import { server } from "../msw/server";

const { openExternal } = vi.hoisted(() => ({
  openExternal: vi.fn(() => Promise.resolve()),
}));
vi.mock("@/lib/api", () => ({ settingsApi: { openExternal } }));

const { copyText } = vi.hoisted(() => ({
  copyText: vi.fn(() => Promise.resolve()),
}));
vi.mock("@/lib/clipboard", () => ({ copyText }));

const { toast } = vi.hoisted(() => ({
  toast: { success: vi.fn(), error: vi.fn() },
}));
vi.mock("@/lib/toast", () => ({ toast }));

// 测试的 i18n 是空资源，推广语传了 defaultValue: "" 会变成空串；这里让 t() 原样返回 key
vi.mock("react-i18next", () => ({
  useTranslation: () => ({ t: (key: string) => key }),
}));

function renderSection(
  props: Partial<React.ComponentProps<typeof ApiKeySection>> = {},
) {
  return render(
    <ApiKeySection
      value=""
      onChange={() => {}}
      category="third_party"
      shouldShowLink
      websiteUrl="https://example.com/keys"
      partnerPromotionKey="kimi"
      {...props}
    />,
  );
}

describe("ApiKeySection", () => {
  it("shows the preset's promotion under the input next to the API Key link", () => {
    renderSection();

    expect(
      screen.getByRole("link", { name: /providerForm\.getApiKey/ }),
    ).toHaveAttribute("href", "https://example.com/keys");
    expect(
      screen.getByText("providerForm.partnerPromotion.kimi"),
    ).toBeInTheDocument();
  });

  it("opens the API Key website via settingsApi.openExternal", async () => {
    openExternal.mockClear();
    renderSection();

    const link = screen.getByRole("link", { name: /providerForm\.getApiKey/ });
    expect(link).not.toHaveAttribute("target");
    await userEvent.click(link);

    expect(openExternal).toHaveBeenCalledWith("https://example.com/keys");
  });

  it("hides the promotion when the API Key link is hidden", () => {
    renderSection({ category: "official", shouldShowLink: false });

    expect(
      screen.queryByText("providerForm.partnerPromotion.kimi"),
    ).not.toBeInTheDocument();
  });

  it("renders nothing extra for presets without a promotion", () => {
    const { container } = renderSection({ partnerPromotionKey: undefined });

    expect(container.querySelector("p")).toBeNull();
  });

  it("turns off autocorrect and auto-capitalization on the key input", () => {
    const { container } = renderSection({ value: "sk-test" });
    const input = container.querySelector("input");

    expect(input).toHaveAttribute("autocorrect", "off");
    expect(input).toHaveAttribute("autocapitalize", "off");
    expect(input).toHaveAttribute("spellcheck", "false");
  });

  it("copies the whole key from the label row", async () => {
    copyText.mockClear();
    renderSection({ value: "sk-abcdef1234567890" });

    await userEvent.click(screen.getByRole("button", { name: /common\.copy/ }));

    expect(copyText).toHaveBeenCalledWith("sk-abcdef1234567890");
  });

  it("copies the trimmed key, matching what forms save", async () => {
    copyText.mockClear();
    renderSection({ value: "  sk-abcdef1234567890\n" });

    await userEvent.click(screen.getByRole("button", { name: /common\.copy/ }));

    expect(copyText).toHaveBeenCalledWith("sk-abcdef1234567890");
  });

  it("hides the copy button while the key is empty", () => {
    renderSection({ value: "" });

    expect(
      screen.queryByRole("button", { name: /common\.copy/ }),
    ).not.toBeInTheDocument();
  });

  it("shows the failure toast when copying fails", async () => {
    copyText.mockRejectedValueOnce(new Error("clipboard denied"));
    toast.error.mockClear();
    renderSection({ value: "sk-abcdef1234567890" });

    await userEvent.click(screen.getByRole("button", { name: /common\.copy/ }));

    expect(toast.error).toHaveBeenCalledWith("apiKeyInput.copyFailed");
  });

  it("hides the copy button when the input is disabled", () => {
    renderSection({ value: "sk-abcdef1234567890", category: "official" });

    expect(
      screen.queryByRole("button", { name: /common\.copy/ }),
    ).not.toBeInTheDocument();
  });

  it("hides the copy button when the key is whitespace only", () => {
    renderSection({ value: "   " });

    expect(
      screen.queryByRole("button", { name: /common\.copy/ }),
    ).not.toBeInTheDocument();
  });
});

describe("ApiKeySection variable references", () => {
  it("keeps the reference as plain text without flashing unknown while loading", () => {
    renderSection({ value: "{{MY_KEY}}" });
    const input = screen.getByDisplayValue("{{MY_KEY}}");
    expect(input).toHaveAttribute("type", "text");
    expect(screen.queryByTestId("api-key-ref-status")).toBeNull();
  });

  it("shows unknown once an empty variable list finishes loading", async () => {
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([]),
      ),
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={client}>
        <ApiKeySection
          value="{{MY_KEY}}"
          onChange={() => {}}
          category="third_party"
          shouldShowLink
          websiteUrl="https://example.com/keys"
          partnerPromotionKey="kimi"
        />
      </QueryClientProvider>,
    );
    expect(await screen.findByTestId("api-key-ref-status")).toHaveTextContent(
      "apiKeyVars.ref.unknown",
    );
  });

  it("reveals partial variable syntax and supports keyboard autocomplete selection", async () => {
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([
          {
            name: "ALPHA_KEY",
            enabled: true,
            scriptDir: "/scripts/alpha",
            hasValue: true,
            maskedValue: "sk-a…1234",
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
          {
            name: "BETA_KEY",
            enabled: true,
            scriptDir: "/scripts/beta",
            hasValue: false,
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
        ]),
      ),
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const Controlled = () => {
      const [val, setVal] = useState("{{");
      return (
        <QueryClientProvider client={client}>
          <ApiKeySection
            value={val}
            onChange={setVal}
            category="third_party"
            shouldShowLink={false}
            websiteUrl=""
          />
        </QueryClientProvider>
      );
    };
    const user = userEvent.setup();
    render(<Controlled />);
    const input = screen.getByRole("combobox");
    expect(input).toHaveAttribute("type", "text");
    await user.click(input);
    expect(await screen.findByRole("listbox")).toBeInTheDocument();
    await user.keyboard("{ArrowDown}{Enter}");
    await waitFor(() => expect(input).toHaveValue("{{BETA_KEY}}"));
  });

  it("closes the autocomplete listbox on Escape", async () => {
    server.use(
      http.post("http://tauri.local/list_api_key_vars", () =>
        HttpResponse.json([
          {
            name: "ALPHA_KEY",
            enabled: true,
            scriptDir: "/scripts/alpha",
            hasValue: true,
            maskedValue: "sk-a…1234",
            state: { consecutiveFailures: 0, needsAttention: false },
            references: [],
          },
        ]),
      ),
    );
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={client}>
        <ApiKeySection
          value="{{"
          onChange={() => {}}
          category="third_party"
          shouldShowLink={false}
          websiteUrl=""
        />
      </QueryClientProvider>,
    );
    const input = screen.getByRole("combobox");
    await user.click(input);
    expect(await screen.findByRole("listbox")).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(screen.queryByRole("listbox")).toBeNull();
  });

  it("does not show reference hints when references are not allowed", () => {
    renderSection({ value: "{{MY_KEY}}", allowVarRef: false });
    expect(screen.queryByTestId("api-key-ref-status")).toBeNull();
    expect(screen.getByDisplayValue("{{MY_KEY}}")).toHaveAttribute(
      "type",
      "password",
    );
  });

  it("keeps a disabled API Key input free of variable-reference UI", () => {
    renderSection({ value: "{{MY_KEY}}", disabled: true });

    expect(screen.queryByTestId("api-key-ref-status")).toBeNull();
    expect(screen.getByDisplayValue("{{MY_KEY}}")).toBeDisabled();
    expect(screen.getByDisplayValue("{{MY_KEY}}")).toHaveAttribute(
      "type",
      "password",
    );
  });
});
