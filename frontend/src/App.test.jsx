import { axe } from "jest-axe";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import App from "./App";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
  window.history.replaceState({}, "", "/");
});

function renderAt(path) {
  window.history.replaceState({}, "", path);
  return render(<App />);
}

describe("public routes", () => {
  it("renders a labelled, accessible landing page", async () => {
    const { container } = renderAt("/");
    expect(screen.getByRole("heading", { name: /see your security clearly/i })).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Main navigation" })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("keeps the feature page heading hierarchy accessible", async () => {
    const { container } = renderAt("/features");
    expect(await axe(container)).toHaveNoViolations();
  });

  it.each([
    ["/features", /security signals, with context/i],
    ["/how-it-works", /transparent path from asset to action/i],
    ["/security", /clear boundaries are a security feature/i],
    ["/about", /a calmer view of website security/i],
    ["/contact", /we’re listening/i],
    ["/login", /sign in to securescope/i],
    ["/register", /start securing your assets/i],
    ["/forgot-password", /reset your password/i],
    ["/reset-password", /choose a new password/i],
    ["/verify-email", /verify your email/i],
    ["/terms", /terms of use/i],
    ["/privacy", /privacy notice/i],
  ])("provides a real page at %s", (path, heading) => {
    renderAt(path);
    expect(screen.getByRole("heading", { name: heading, level: 1 })).toBeInTheDocument();
  });

  it("labels authentication inputs for assistive technology", () => {
    renderAt("/login");
    expect(screen.getByRole("textbox", { name: "Email address" })).toHaveAttribute("type", "email");
    expect(screen.getByLabelText("Password")).toHaveAttribute("type", "password");
  });

  it("shows a server-enforced login cooldown with a visible timer", async () => {
    vi.stubGlobal("fetch", vi.fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ csrf_token: "csrf" }) })
      .mockResolvedValueOnce({
        ok: false,
        status: 429,
        json: async () => ({
          detail: "For your security, login is temporarily unavailable.",
          retry_after_seconds: 90,
        }),
      }));
    renderAt("/login");
    screen.getByLabelText("Email address").focus();
    fireEvent.change(screen.getByLabelText("Email address"), { target: { value: "person@example.com" } });
    fireEvent.change(screen.getByLabelText("Password"), { target: { value: "not-the-password" } });
    fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("status")).toHaveTextContent("1:30");
    expect(screen.getByRole("button", { name: /try again in 1:30/i })).toBeDisabled();
  });
});

describe("authenticated navigation", () => {
  function mockSession() {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({
        id: 1,
        name: "Test User",
        email: "person@example.com",
        role: "owner",
        email_verified: true,
      }),
    }));
  }

  it("announces the mobile menu state, supports Escape, and restores focus", async () => {
    mockSession();
    renderAt("/app/scans/new");
    await screen.findByRole("heading", { name: "New security scan", level: 1 });
    const menuButton = screen.getByRole("button", { name: "Open navigation" });
    fireEvent.click(menuButton);
    expect(menuButton).toHaveAttribute("aria-expanded", "true");
    await waitFor(() => expect(screen.getByRole("link", { name: /overview/i })).toHaveFocus());
    fireEvent.keyDown(document, { key: "Escape" });
    expect(menuButton).toHaveAttribute("aria-expanded", "false");
    expect(menuButton).toHaveFocus();
  });

  it("gates the scan action on the explicit authorization attestation", async () => {
    mockSession();
    const { container } = renderAt("/app/scans/new");
    await screen.findByRole("heading", { name: "New security scan", level: 1 });
    expect(screen.getByLabelText(/Public website URL/)).toBeRequired();
    const startButton = screen.getByRole("button", { name: /start passive check/i });
    expect(startButton).toBeDisabled();
    fireEvent.click(screen.getByRole("checkbox"));
    expect(startButton).toBeEnabled();
    expect(await axe(container)).toHaveNoViolations();
  });

  it("renders persisted dashboard data with accessible section hierarchy", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path) => ({
      ok: true,
      json: async () => String(path).endsWith("/api/auth/me")
        ? { id: 1, name: "Test User", email: "person@example.com", role: "owner", email_verified: true }
        : {
          total_scans: 0,
          assets_count: 0,
          status_counts: { queued: 0, running: 0, completed: 0, failed: 0 },
          severity_counts: { high: 0, medium: 0, low: 0, info: 0 },
          findings_over_time: [{ date: "2026-01-01", count: 0 }],
          recent_scans: [],
        },
    })));
    const { container } = renderAt("/app");
    await screen.findByRole("heading", { name: "Welcome, Test", level: 1 });
    await waitFor(() => expect(screen.getByText("No scans yet")).toBeInTheDocument());
    expect(await axe(container)).toHaveNoViolations();
  });

  it("does not expose administrator navigation or data to an ordinary user", async () => {
    mockSession();
    renderAt("/admin");
    expect(await screen.findByText("Administrator access required")).toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "Admin overview" })).not.toBeInTheDocument();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it("uses a semantic table for administrator records", async () => {
    vi.stubGlobal("fetch", vi.fn().mockImplementation(async (path) => ({
      ok: true,
      json: async () => String(path).endsWith("/api/auth/me")
        ? { id: 2, name: "Admin User", email: "admin@example.com", role: "admin", email_verified: true }
        : { users: [{ id: 1, name: "Test User", email: "person@example.com", role: "owner", created_at: "2026-01-01" }] },
    })));
    const { container } = renderAt("/admin/users");
    await screen.findByRole("heading", { name: "User management", level: 1 });
    expect(await screen.findByRole("table", { name: "Registered users" })).toBeInTheDocument();
    expect(screen.getByRole("columnheader", { name: "Email" })).toBeInTheDocument();
    expect(screen.getByRole("cell", { name: "person@example.com" })).toBeInTheDocument();
    expect(await axe(container)).toHaveNoViolations();
  });
});
