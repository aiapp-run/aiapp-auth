window.__ModuleLoader__.load({id:"@aiapp-run/dsh-auth",factory:require=>{var module={exports:{}};var exports=module.exports;
"use strict";
var __create = Object.create;
var __defProp = Object.defineProperty;
var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
var __getOwnPropNames = Object.getOwnPropertyNames;
var __getProtoOf = Object.getPrototypeOf;
var __hasOwnProp = Object.prototype.hasOwnProperty;
var __export = (target, all) => {
  for (var name2 in all)
    __defProp(target, name2, { get: all[name2], enumerable: true });
};
var __copyProps = (to, from, except, desc) => {
  if (from && typeof from === "object" || typeof from === "function") {
    for (let key of __getOwnPropNames(from))
      if (!__hasOwnProp.call(to, key) && key !== except)
        __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
  }
  return to;
};
var __toESM = (mod, isNodeMode, target) => (target = mod != null ? __create(__getProtoOf(mod)) : {}, __copyProps(
  // If the importer is in node compatibility mode or this is not an ESM
  // file that has been converted to a CommonJS file using a Babel-
  // compatible transform (i.e. "__esModule" has not been set), then set
  // "default" to the CommonJS "module.exports" for node compatibility.
  isNodeMode || !mod || !mod.__esModule ? __defProp(target, "default", { value: mod, enumerable: true }) : target,
  mod
));
var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

// src/client.ts
var client_exports = {};
__export(client_exports, {
  DshSsoSidebarFooterAction: () => DshSsoSidebarFooterAction,
  apply: () => apply,
  buildLoginHref: () => buildLoginHref,
  inject: () => inject,
  name: () => name,
  sanitizeSameOriginPath: () => sanitizeSameOriginPath
});
module.exports = __toCommonJS(client_exports);
var React = __toESM(require("react"), 1);
var h = React.createElement;
var name = "@aiapp-run/dsh-auth";
var inject = ["slots"];
var SSO_FOOTER_SLOT_ID = "aiapp-dsh-auth-sso";
function isZhLocale() {
  if (typeof document === "undefined") return false;
  const lang = document.documentElement?.lang ?? "";
  return lang.toLowerCase().startsWith("zh");
}
function sanitizeSameOriginPath(raw, fallback) {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (trimmed.length === 0 || !trimmed.startsWith("/") || trimmed.startsWith("//") || trimmed.startsWith("/\\") || /[\x00-\x1f\x7f\\]/.test(trimmed)) {
    return fallback;
  }
  return trimmed;
}
function buildLoginHref(loginUrl) {
  const safeLoginUrl = sanitizeSameOriginPath(loginUrl, "/auth/login");
  if (typeof window === "undefined") return safeLoginUrl;
  const returnTo = `${window.location.pathname}${window.location.search}`;
  const sep = safeLoginUrl.includes("?") ? "&" : "?";
  const lang = isZhLocale() ? "zh-CN" : "en";
  return `${safeLoginUrl}${sep}return_to=${encodeURIComponent(returnTo || "/")}&lang=${lang}`;
}
function renderLegalLinksRow(zh) {
  const lang = zh ? "zh-CN" : "en";
  const linkStyle = {
    color: "inherit",
    opacity: 0.75,
    textDecoration: "underline",
    fontSize: "11px"
  };
  return h(
    "div",
    {
      "data-testid": "dsh-sso-legal-links",
      style: {
        display: "flex",
        justifyContent: "center",
        gap: "10px",
        flexWrap: "wrap",
        padding: "0 4px"
      }
    },
    h(
      "a",
      {
        href: `/terms?lang=${lang}`,
        target: "_blank",
        rel: "noopener noreferrer",
        style: linkStyle
      },
      zh ? "\u670D\u52A1\u6761\u6B3E" : "Terms"
    ),
    h(
      "a",
      {
        href: `/privacy?lang=${lang}`,
        target: "_blank",
        rel: "noopener noreferrer",
        style: linkStyle
      },
      zh ? "\u9690\u79C1\u653F\u7B56" : "Privacy"
    )
  );
}
function DshSsoSidebarFooterAction() {
  const [session, setSession] = React.useState({
    loading: true,
    authenticated: false,
    loginUrl: "/auth/login",
    logoutUrl: "/auth/logout"
  });
  const [busy, setBusy] = React.useState(false);
  React.useEffect(() => {
    let active = true;
    void fetch("/api/auth/session", {
      credentials: "same-origin",
      cache: "no-store",
      redirect: "manual"
    }).then(async (res) => {
      if (String(res.type) === "opaqueredirect" || !res.ok) {
        void res.body?.cancel().catch(() => {
        });
        return null;
      }
      return await res.json();
    }).then((data) => {
      if (!active) return;
      if (!data || data.authenticated !== true) {
        setSession({
          loading: false,
          authenticated: false,
          loginUrl: sanitizeSameOriginPath(data?.loginUrl, "/auth/login"),
          logoutUrl: "/auth/logout"
        });
        return;
      }
      const userId = typeof data.user?.id === "string" ? data.user.id : void 0;
      const displayName = typeof data.user?.displayName === "string" ? data.user.displayName : void 0;
      setSession({
        loading: false,
        authenticated: true,
        ...userId !== void 0 ? { userId } : {},
        ...displayName !== void 0 ? { displayName } : {},
        loginUrl: "/auth/login",
        logoutUrl: sanitizeSameOriginPath(data.logoutUrl, "/auth/logout")
      });
    }).catch(() => {
      if (!active) return;
      setSession({
        loading: false,
        authenticated: false,
        loginUrl: "/auth/login",
        logoutUrl: "/auth/logout"
      });
    });
    return () => {
      active = false;
    };
  }, []);
  const zh = isZhLocale();
  const handleSignIn = () => {
    if (typeof window === "undefined") return;
    window.location.assign(buildLoginHref(session.loginUrl));
  };
  const handleSignOut = () => {
    if (busy) return;
    setBusy(true);
    void fetch(sanitizeSameOriginPath(session.logoutUrl, "/auth/logout"), {
      method: "POST",
      credentials: "same-origin",
      cache: "no-store",
      redirect: "manual"
    }).then((res) => {
      void res.body?.cancel().catch(() => {
      });
    }).catch(() => {
    }).finally(() => {
      setBusy(false);
      setSession({
        loading: false,
        authenticated: false,
        loginUrl: "/auth/login",
        logoutUrl: "/auth/logout"
      });
    });
  };
  if (session.authenticated) {
    const label = session.displayName ?? session.userId ?? (zh ? "\u5DF2\u767B\u5F55" : "Signed in");
    return h(
      "div",
      {
        style: {
          display: "flex",
          flexDirection: "column",
          gap: "6px",
          width: "100%"
        }
      },
      h(
        "div",
        {
          "data-testid": "dsh-sso-footer",
          style: {
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: "8px",
            width: "100%",
            padding: "6px 8px",
            borderRadius: "8px",
            fontSize: "13px"
          }
        },
        h(
          "span",
          {
            style: {
              overflow: "hidden",
              textOverflow: "ellipsis",
              whiteSpace: "nowrap",
              fontWeight: 500
            },
            title: label
          },
          label
        ),
        h(
          "button",
          {
            type: "button",
            disabled: busy,
            onClick: handleSignOut,
            "data-testid": "dsh-sso-logout-button",
            style: {
              border: "1px solid currentColor",
              background: "transparent",
              color: "inherit",
              borderRadius: "6px",
              padding: "4px 8px",
              fontSize: "12px",
              cursor: busy ? "wait" : "pointer",
              flexShrink: 0
            }
          },
          zh ? "\u9000\u51FA\u767B\u5F55" : "Sign out"
        )
      ),
      renderLegalLinksRow(zh)
    );
  }
  return h(
    "div",
    {
      style: {
        display: "flex",
        flexDirection: "column",
        gap: "6px",
        width: "100%"
      }
    },
    h(
      "button",
      {
        type: "button",
        disabled: session.loading,
        onClick: handleSignIn,
        "data-testid": "dsh-sso-login-button",
        style: {
          width: "100%",
          padding: "8px 12px",
          borderRadius: "8px",
          border: "1px solid currentColor",
          background: "transparent",
          color: "inherit",
          fontSize: "13px",
          fontWeight: 500,
          cursor: "pointer"
        }
      },
      zh ? "SSO \u767B\u5F55" : "Sign in with SSO"
    ),
    renderLegalLinksRow(zh)
  );
}
function apply(ctx) {
  if (!ctx?.slots || typeof ctx.slots.inject !== "function" || typeof ctx.slots.register !== "function") {
    return;
  }
  const registerFooter = () => ctx.slots.inject(
    "sidebar.footer.action",
    () => ctx.slots.register(
      {
        name: "sidebar.footer.action",
        id: SSO_FOOTER_SLOT_ID
      },
      DshSsoSidebarFooterAction
    )
  );
  if (typeof ctx.effect === "function") {
    ctx.effect(registerFooter);
  } else {
    registerFooter();
  }
}

return module.exports}});
