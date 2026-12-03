#!/usr/bin/env python3
"""Run the fixed Safari and Chrome release-site gate on disposable macOS."""

from __future__ import annotations

import argparse
import json
import os
import plistlib
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
from contextlib import ExitStack
from pathlib import Path
from typing import Callable

import chromium_semantic_packaged_smoke as chromium
import live_site_contract
import live_site_runtime_observation
import live_site_socks_observation
import pf_anchor_smoke as pf
import pf_installed_lifecycle_smoke as lifecycle

SCHEMA_VERSION = 2
SITES = {
    "xpersonatoy.com": {
        "deadline_ms": 20_000,
        "denials": (
            "this connection is not secure",
            "does not support connecting securely over https",
            "cannot establish a secure connection",
        ),
    },
    "app.aikido.dev": {
        "deadline_ms": 30_000,
        "denials": ("err_empty_response", "site can't be reached"),
    },
    "weather.com": {
        "deadline_ms": 25_000,
        "denials": ("this content is no longer available in your area",),
    },
    "capacitorjs.com": {
        "deadline_ms": 25_000,
        "denials": (
            "sorry, you have been blocked",
            "you are unable to access capacitorjs.com",
        ),
    },
}
MIN_DOCUMENT_BYTES = 512
CONTROL_MAX_BYTES = 128 * 1024
ALLOWED_PROTOCOLS = {"h2", "http/1.1", "h3"}
INTERACTIVE_SETTLE_SECONDS = 0.5
DOCUMENT_ACTIVATION_WORDS = 4
UINT32_MAX = (1 << 32) - 1
CHALLENGE_MARKERS = (
    "checking your browser",
    "verify you are human",
    "just a moment",
    "cf-chl-",
)
# A generic captcha string is often shipped in a dormant third-party script.
# It is challenge evidence only when the rendered page exposes it to the user;
# the Safari and Chrome paths derive that one fixed boolean from visible text
# or a visibility-gated challenge widget.
WEAK_VISIBLE_CHALLENGE_MARKERS = ("captcha",)
# A curl control sees source bytes, not rendered visibility.  Therefore it may
# only use the unambiguous raw markers; generic `captcha` remains browser-only
# evidence so dormant third-party scripts cannot make a healthy control route
# look like a challenge.
TERMINAL_BROWSER_REASONS = live_site_contract.TERMINAL_BROWSER_REASONS

DocumentActivationId = tuple[int, int, int, int]
InteractiveConfirmation = tuple[float, DocumentActivationId]


class LiveSiteError(RuntimeError):
    pass


def _observe_runtime(
    observation: dict[str, object] | None,
    observer: Callable[[], dict] | None,
) -> None:
    if observation is None or observer is None:
        return
    try:
        observation["runtime"] = observer()
    except BaseException:
        # Evidence collection must neither replace the browser failure nor
        # prevent its finally block from cleaning up the owned fixture.
        observation["runtime"] = {"state": "unavailable"}


def _require_protected_ci() -> None:
    expected = {
        "CI": "true",
        "GITHUB_ACTIONS": "true",
        "SLIPSTREAM_DISPOSABLE_CI": "1",
        "SLIPSTREAM_RELEASE_READINESS": "1",
    }
    missing = [key for key, value in expected.items() if os.environ.get(key) != value]
    if missing or sys.platform != "darwin" or os.geteuid() != 0:
        raise LiveSiteError("live-site gate requires protected disposable macOS CI")


def _readiness_blocker(host: str, signals: dict[str, object]) -> str | None:
    title = str(signals.get("title") or "").casefold()
    main_text = int(signals.get("main_text_length") or 0)
    app_text = int(signals.get("app_text_length") or 0)
    if signals.get("https") is not True or signals.get("secure_context") is not True:
        return "readiness_context_invalid"
    if not isinstance(signals.get("visible_challenge_marker"), bool):
        raise ValueError("invalid visible challenge signal")
    if not isinstance(signals.get("host_matches"), bool):
        raise ValueError("invalid target host signal")
    if signals.get("host_matches") is not True:
        return "readiness_context_invalid"
    if not isinstance(signals.get("dom_content_loaded"), bool):
        raise ValueError("invalid DOMContentLoaded signal")
    ready_state = signals.get("ready_state")
    if ready_state not in {"loading", "interactive", "complete"}:
        raise ValueError("invalid document ready state")
    if signals.get("visible_body") is not True:
        return "readiness_visibility_missing"
    if signals.get("next_hop_protocol") not in ALLOWED_PROTOCOLS:
        return "readiness_transport_missing"
    if host == "xpersonatoy.com":
        if "starrtoy" not in title:
            return "readiness_title_mismatch"
        if main_text < 80:
            return "readiness_content_missing"
    elif host == "app.aikido.dev":
        if "aikido security" not in title:
            return "readiness_title_mismatch"
        if (
            signals.get("visible_app") is not True
            or signals.get("preloader_visible") is not False
        ):
            return "readiness_visibility_missing"
        if app_text < 20:
            return "readiness_content_missing"
    elif host == "weather.com":
        if "weather" not in title:
            return "readiness_title_mismatch"
        if main_text < 100:
            return "readiness_content_missing"
    elif host == "capacitorjs.com":
        if "capacitor" not in title:
            return "readiness_title_mismatch"
        if main_text < 100:
            return "readiness_content_missing"
    else:
        return "readiness_content_missing"
    if ready_state == "complete" and signals.get("dom_content_loaded") is True:
        return None
    # `interactive` means the DOM has been parsed. DOMContentLoaded additionally
    # proves deferred/module work reached its fixed milestone. Preserve this as
    # an explicit temporal candidate; the browser loops require a second atomic
    # positive snapshot with a conservative lower-bound separation before
    # promoting it to `usable`. `loading` remains non-passing and does not start
    # that candidate sequence.
    if ready_state == "interactive" and signals.get("dom_content_loaded") is True:
        return "readiness_document_pending_semantic_ready"
    return "readiness_document_pending"


def _positive_readiness(host: str, signals: dict[str, object]) -> bool:
    return _readiness_blocker(host, signals) is None


def _settle_observation(
    outcome: str,
    reason: str,
    signals: dict[str, object] | None,
    *,
    observation_started_at: float,
    observation_completed_at: float,
    document_activation_id: DocumentActivationId | None,
    interactive_confirmation: InteractiveConfirmation | None,
    confirmation_deadline: float,
) -> tuple[str, str, InteractiveConfirmation | None, bool]:
    if (
        isinstance(observation_started_at, bool)
        or not isinstance(observation_started_at, (int, float))
        or isinstance(observation_completed_at, bool)
        or not isinstance(observation_completed_at, (int, float))
        or observation_started_at > observation_completed_at
    ):
        return "terminal_error", "browser_observation_failed", None, True
    if outcome in {"regional_access_denied", "edge_access_denied"}:
        return outcome, reason, None, True
    if observation_completed_at >= confirmation_deadline:
        if outcome == "usable":
            return "terminal_error", "readiness_timeout", None, True
        return outcome, reason, None, True
    if outcome == "usable":
        return outcome, reason, None, True
    if (
        outcome != "terminal_error"
        or reason != "readiness_document_pending_semantic_ready"
        or not isinstance(signals, dict)
        or signals.get("ready_state") != "interactive"
    ):
        return outcome, reason, None, False
    if document_activation_id is None:
        return "terminal_error", "browser_observation_failed", None, True
    if (
        interactive_confirmation is None
        or interactive_confirmation[1] != document_activation_id
    ):
        # The first candidate begins no earlier than response receipt, after
        # its page-side snapshot has definitely happened. Later confirmations
        # use the next request start, before that snapshot can happen. This
        # conservative bracket prevents CDP/WebDriver response latency from
        # contributing to the required settle interval. A replacement document
        # is always a new first candidate, even when it has the same host and
        # semantic signals as the prior activation.
        return (
            outcome,
            reason,
            (observation_completed_at, document_activation_id),
            False,
        )
    interactive_confirmation_since = interactive_confirmation[0]
    if observation_started_at < interactive_confirmation_since:
        return outcome, reason, None, False
    if (
        observation_started_at - interactive_confirmation_since
        >= INTERACTIVE_SETTLE_SECONDS
    ):
        return "usable", "", interactive_confirmation, True
    return outcome, reason, interactive_confirmation, False


def _parse_document_activation_id(value: object) -> DocumentActivationId | None:
    if (
        not isinstance(value, list)
        or len(value) != DOCUMENT_ACTIVATION_WORDS
        or any(
            type(word) is not int or not 0 <= word <= UINT32_MAX
            for word in value
        )
    ):
        return None
    return (value[0], value[1], value[2], value[3])


def _classify_evidence(
    host: str,
    *,
    document_bytes: int,
    denial_detected: bool,
    challenge_detected: bool,
    signals: dict[str, object] | None = None,
) -> tuple[str, str]:
    if document_bytes < MIN_DOCUMENT_BYTES:
        return "terminal_error", "document_too_short"
    if denial_detected:
        if host == "weather.com":
            return "regional_access_denied", "regional_access_denied"
        if host == "capacitorjs.com":
            return "edge_access_denied", "edge_access_denied"
        return "terminal_error", "navigation_denied"
    if challenge_detected:
        return "challenge_or_auth", "challenge_or_auth"
    if signals is None:
        return "terminal_error", "readiness_signals_invalid"
    try:
        blocker = _readiness_blocker(host, signals)
    except (TypeError, ValueError):
        return "terminal_error", "readiness_signals_invalid"
    if blocker is None:
        return "usable", ""
    return "terminal_error", blocker


def _classify_document_evidence(
    host: str, document: str, signals: dict[str, object] | None = None
) -> tuple[str, str]:
    lowered = document.casefold()
    visible_weak_challenge = (
        isinstance(signals, dict)
        and signals.get("visible_challenge_marker") is True
    )
    return _classify_evidence(
        host,
        document_bytes=len(document.encode("utf-8")),
        denial_detected=any(marker in lowered for marker in SITES[host]["denials"]),
        challenge_detected=(
            any(marker in lowered for marker in CHALLENGE_MARKERS)
            or visible_weak_challenge
        ),
        signals=signals,
    )


def _classify_browser_evidence(host: str, evidence: object) -> tuple[str, str]:
    expected = {
        "challenge_detected",
        "denial_detected",
        "document_activation_id",
        "document_bytes",
        "signals",
    }
    if not isinstance(evidence, dict) or set(evidence) != expected:
        return "terminal_error", "document_invalid"
    document_bytes = evidence.get("document_bytes")
    denial_detected = evidence.get("denial_detected")
    challenge_detected = evidence.get("challenge_detected")
    raw_document_activation_id = evidence.get("document_activation_id")
    signals = evidence.get("signals")
    if (
        isinstance(document_bytes, bool)
        or not isinstance(document_bytes, int)
        or document_bytes < 0
        or not isinstance(denial_detected, bool)
        or not isinstance(challenge_detected, bool)
    ):
        return "terminal_error", "document_invalid"
    document_activation_id = _parse_document_activation_id(
        raw_document_activation_id
    )
    if (
        raw_document_activation_id is not None
        and document_activation_id is None
    ) or (
        document_bytes >= MIN_DOCUMENT_BYTES
        and document_activation_id is None
    ):
        return "terminal_error", "document_invalid"
    return _classify_evidence(
        host,
        document_bytes=document_bytes,
        denial_detected=denial_detected,
        challenge_detected=challenge_detected,
        # Keep the prior classifier ordering: a fixed denial or challenge is
        # still meaningful even if the accompanying readiness object is bad.
        signals=signals if isinstance(signals, dict) else None,
    )


def _classify_document(
    host: str, document: str, signals: dict[str, object] | None = None
) -> str:
    return _classify_document_evidence(host, document, signals)[0]


def _chrome_command(executable: Path, profile: Path) -> tuple[str, ...]:
    return (
        str(executable),
        "--disable-background-networking",
        "--disable-component-update",
        "--disable-default-apps",
        "--disable-extensions",
        "--disable-features=MediaRouter,OptimizationHints,Translate",
        "--disable-sync",
        "--metrics-recording-only",
        "--no-default-browser-check",
        "--no-first-run",
        "--no-proxy-server",
        "--password-store=basic",
        "--remote-debugging-port=0",
        f"--user-data-dir={profile}",
        "about:blank",
    )


READINESS_EXPRESSION = r"""
(() => {
  const visible = (node) => {
    if (!node) return false;
    const style = getComputedStyle(node);
    const rect = node.getBoundingClientRect();
    return style.display !== 'none' && style.visibility !== 'hidden' &&
      Number(style.opacity || 1) > 0 && rect.width > 0 && rect.height > 0;
  };
  const boundedString = (value, maximum) => String(value || '').slice(0, maximum);
  const textLength = (node) => node ? (node.innerText || '').trim().length : 0;
  const visibleText = document.body ? (document.body.innerText || '').toLowerCase() : '';
  const visibleChallengeWidget = () => {
    const widgetMarkers = ['captcha', 'turnstile', 'challenges.cloudflare.com'];
    const widgets = document.querySelectorAll(
      'iframe, [data-sitekey], [name="cf-turnstile-response"], [name="g-recaptcha-response"], [name="h-captcha-response"]'
    );
    return Array.from(widgets).some((node) => {
      if (!visible(node)) return false;
      if (node.hasAttribute('data-sitekey')) return true;
      if (['cf-turnstile-response', 'g-recaptcha-response', 'h-captcha-response'].includes(node.getAttribute('name'))) return true;
      const descriptor = [
        boundedString(node.getAttribute('title'), 256),
        boundedString(node.getAttribute('src'), 256),
        boundedString(node.getAttribute('class'), 256),
        boundedString(node.id, 256)
      ].join(' ').toLowerCase();
      return widgetMarkers.some((marker) => descriptor.includes(marker));
    });
  };
  const navigation = performance.getEntriesByType('navigation')[0];
  const app = document.querySelector('#app');
  const preloader = document.querySelector('#preloader__root');
  return {
    app_text_length: textLength(app),
    body_text_length: textLength(document.body),
    dom_content_loaded: Boolean(navigation && navigation.domContentLoadedEventEnd > 0),
    response_started: Boolean(navigation && navigation.responseStart > 0),
    response_complete: Boolean(navigation && navigation.responseEnd > 0),
    https: location.protocol === 'https:',
    main_text_length: textLength(document.querySelector('main')),
    next_hop_protocol: navigation ? boundedString(navigation.nextHopProtocol, 32) : '',
    preloader_visible: visible(preloader),
    ready_state: document.readyState,
    secure_context: window.isSecureContext === true,
    title: boundedString(document.title, 512),
    visible_app: visible(app),
    visible_body: visible(document.body),
    visible_challenge_marker: __WEAK_VISIBLE_CHALLENGE_MARKERS__.some((marker) => visibleText.includes(marker)) || visibleChallengeWidget()
  };
})()
""".replace(
    "__WEAK_VISIBLE_CHALLENGE_MARKERS__",
    json.dumps(WEAK_VISIBLE_CHALLENGE_MARKERS),
)


def _readiness_expression(host: str) -> str:
    if host not in SITES:
        raise ValueError("readiness expression host is not in the fixed matrix")
    return (
        "(() => {\n"
        f"  const expectedHost = {json.dumps(host)};\n"
        f"  const signals = ({READINESS_EXPRESSION});\n"
        "  const scheme = location.protocol;\n"
        "  const sameHost = location.hostname.toLowerCase() === expectedHost;\n"
        "  const documentKind = scheme === 'about:' && location.pathname === 'blank' &&\n"
        "    !location.search && !location.hash ? 'about_blank' :\n"
        "    scheme === 'about:' ? 'other_about' :\n"
        "    scheme === 'https:' ? (sameHost ? 'expected_https' : 'other_https') :\n"
        "    scheme === 'http:' ? (sameHost ? 'expected_http' : 'other_http') :\n"
        "    scheme === 'file:' ? 'file' : scheme === 'data:' ? 'data' :\n"
        "    scheme === 'blob:' ? 'blob' : 'other';\n"
        "  return {\n"
        "    ...signals,\n"
        "    document_kind: documentKind,\n"
        "    host_matches: sameHost\n"
        "  };\n"
        "})()"
    )


BROWSER_ERROR_HINT_EXPRESSION = r"""
(observeSafariTLSHosts => {
  // Diagnostic hints from non-web documents only, never readiness authority.
  // English phrases are deliberately incomplete; unknown/localized pages stay
  // unknown. Return no title, body, URL, exception text or arbitrary scheme.
  try {
    const protocol = location.protocol;
    const scheme = new Map([['http:', 'http'], ['https:', 'https'], ['about:', 'about'],
      ['file:', 'file'], ['data:', 'data'], ['blob:', 'blob'],
      ['safari-resource:', 'safari_resource'], ['webkit-error:', 'webkit_error']]).get(protocol) || 'other';
    if (!['safari_resource', 'webkit_error', 'other'].includes(scheme))
      return {state: 'not_applicable', scheme};
    const rawTitle = document.title;
    const rawBody = document.body ? document.body.innerText : '';
    if (typeof rawTitle !== 'string' || typeof rawBody !== 'string')
      return {state: 'unavailable', scheme};
    const text = (rawTitle.slice(0, 256) + '\n' + rawBody.slice(0, 4096))
      .toLowerCase().replace(/[\u2018\u2019]/g, "'");
    const matches = [];
    const hints = {
      host_dns: ["can't find the server", 'cannot find the server',
        'server with the specified hostname could not be found'],
      tls_handshake: ["can't establish a secure connection", 'could not establish a secure connection'],
      connection_lost: ['server unexpectedly dropped the connection', 'network connection was lost'],
      timeout: ['timed out', 'server stopped responding'],
      offline: ['not connected to the internet', 'internet connection appears to be offline'],
      https_only: ['https-only', 'does not support connecting securely over https'],
    };
    for (const [reason, phrases] of Object.entries(hints))
      if (phrases.some(phrase => text.includes(phrase))) matches.push(reason);
    const reason = matches.length === 1 ? matches[0] : matches.length > 1 ? 'ambiguous' : 'unknown';
    const hint = {state: 'observed', scheme, reason,
      text_truncated: rawTitle.length > 256 || rawBody.length > 4096};
    if (observeSafariTLSHosts && scheme === 'safari_resource' && reason === 'tls_handshake' && !hint.text_truncated) {
      // Safari's English StandardErrorPage renders the failing page and server
      // separately. Parse only its complete message inside the native document.
      try {
        const message = document.querySelector('.error-container .text-container > p.error-message')?.innerText;
        if (typeof message !== 'string' || message.length > 3072) return hint;
        const fields = /^Safari can’t open the page “([^“”\s]{1,2048})” because Safari can’t establish a secure connection to the server “([^“”\s]{1,253})”\.$/.exec(message.trim());
        if (!fields) return hint;
        const classify = host => {
          if (!host || host.length > 253 || !host.split('.').every(
            label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(label)
          )) return 'unknown';
          switch (host.toLowerCase()) {
          case 'xpersonatoy.com': return 'apex';
          case 'www.xpersonatoy.com': return 'www';
          default: return 'other';
          }
        };
        // Safari may display the page address without its scheme. Read only a
        // literal hostname; reject credentials, escapes and other schemes.
        const page = /^(?:https:\/\/)?([a-z0-9.-]+)(?::443)?(?:[/?#][^\\\s]*)?$/i.exec(fields[1]);
        hint.requested_page_host = classify(page?.[1]);
        hint.server_host = classify(fields[2]);
      } catch (_) { /* A missing template cannot erase the original hint. */ }
    }
    return hint;
  } catch (_) { return {state: 'unavailable'}; }
})
"""


DOCUMENT_DIAGNOSTICS_EXPRESSION = r"""
(() => {
  // Optional observations only. A failed style/layout read must not invalidate
  // the independently collected readiness signals or make a page usable.
  try {
    const body = document.body;
    const style = body ? getComputedStyle(body) : null;
    const rect = body ? body.getBoundingClientRect() : null;
    return {
      body_present: Boolean(body),
      body_display_none: style ? style.display === 'none' : null,
      body_visibility_hidden: style ? style.visibility === 'hidden' : null,
      body_opacity_nonpositive: style ? Number(style.opacity || 1) <= 0 : null,
      body_rect_positive: rect ? rect.width > 0 && rect.height > 0 : null
    };
  } catch (_) {
    return null;
  }
})()
"""


TRANSPORT_DIAGNOSTICS_EXPRESSION = r"""
(() => {
  // Optional evidence, never readiness. Missing Resource Timing / sheet objects
  // do not prove that a fetch is pending or failed (cache/TAO/buffer limits apply).
  const count = value => typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.min(16777216, Math.floor(value)) : null;
  const ms = value => typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.min(60000, Math.floor(value)) : null;
  const timing = entry => entry ? {
    encoded_bytes: count(entry.encodedBodySize), decoded_bytes: count(entry.decodedBodySize),
    transfer_bytes: count(entry.transferSize), response_end_ms: ms(entry.responseEnd),
    dom_content_loaded_end_ms: ms(entry.domContentLoadedEventEnd),
    load_event_end_ms: ms(entry.loadEventEnd)
  } : null;
  try {
    const resources = performance.getEntriesByType('resource');
    const navigation = performance.getEntriesByType('navigation')[0];
    const nodes = document.querySelectorAll('link[rel~="stylesheet"], script');
    const byURL = new Map();
    for (let i = 0; i < Math.min(resources.length, 1024); i++) {
      byURL.set(resources[i].name, resources[i]);
    }
    // Keep a bounded prefix AND the actual tail: a parser can be waiting beyond
    // a long, healthy head full of scripts/styles. DOM ordinals are only valid
    // for this snapshot, not identifiers across mutation or another response.
    const prefixLength = Math.min(nodes.length, 256);
    const tailStart = Math.max(0, nodes.length - 8);
    const indices = Array.from({length: prefixLength}, (_, i) => i);
    for (let i = Math.max(prefixLength, tailStart); i < nodes.length; i++) indices.push(i);
    let styles = 0, attached = 0, scripts = 0, timedScripts = 0, unavailable = 0;
    const missingNodes = [];
    const tailNodes = [];
    let lastNode = null;
    for (const i of indices) {
      const node = nodes[i];
      try {
        const isStyle = node.tagName === 'LINK';
        const rawURL = isStyle ? node.href : node.src;
        const url = rawURL ? new URL(rawURL, document.baseURI) : null;
        const entry = url ? byURL.get(url.href) : null;
        const type = (node.type || '').toLowerCase();
        lastNode = {
          ordinal: i, kind: isStyle ? 'stylesheet' : 'script',
          in_body: Boolean(document.body && document.body.contains(node)),
          external: Boolean(url), same_origin: url ? url.origin === location.origin : null,
          async: isStyle ? null : Boolean(node.async), defer: isStyle ? null : Boolean(node.defer),
          classic_script: isStyle ? null : !type || /^(application|text)\/(x-)?(java|ecma)script$/.test(type),
          sheet_attached: isStyle ? Boolean(node.sheet) : null,
          disabled: isStyle ? Boolean(node.disabled) : null,
          media_matches: isStyle ? (!node.media || matchMedia(node.media).matches) : null,
          timing: timing(entry)
        };
        if (isStyle) { styles++; if (lastNode.sheet_attached) attached++; }
        if (!isStyle && url) { scripts++; if (entry) timedScripts++; }
        if ((isStyle && !lastNode.sheet_attached && !lastNode.disabled && lastNode.media_matches)
            || (!isStyle && url && !entry)) {
          missingNodes.push(lastNode);
        }
      } catch (_) {
        unavailable++;
        lastNode = {ordinal: i, observation_unavailable: true};
      }
      if (i >= tailStart) tailNodes.push(lastNode);
    }
    // Untimed async scripts must not crowd unresolved active styles out of the
    // bounded report. A classic !async/!defer script is only a candidate, not
    // proof of a parser block: it may have been dynamically inserted.
    const priority = node => node.kind === 'stylesheet' ? 0 :
      node.classic_script && !node.async && !node.defer ? 1 : 2;
    missingNodes.sort((a, b) => priority(a) - priority(b) || a.ordinal - b.ordinal);
    return {
      navigation: timing(navigation), resource_count: count(resources.length),
      node_count: count(nodes.length), resources_truncated: resources.length > 1024,
      nodes_attempted: indices.length, nodes_observed: indices.length - unavailable,
      nodes_unavailable: unavailable, nodes_truncated: nodes.length > indices.length,
      stylesheets_observed: styles,
      stylesheets_attached: attached, external_scripts_observed: scripts,
      external_scripts_with_timing: timedScripts, missing_nodes: missingNodes.slice(0, 16),
      missing_nodes_truncated: missingNodes.length > 16, last_scanned_node: lastNode,
      tail_nodes: tailNodes
    };
  } catch (_) { return null; }
})()
"""


def _browser_evidence_expression(host: str) -> str:
    denials = json.dumps(SITES[host]["denials"])
    challenges = json.dumps(CHALLENGE_MARKERS)
    # Both CDP and WebDriver use this one compact, atomic observation. Inspect
    # the document inside the page and return only fixed booleans, a byte count,
    # one opaque fixed-size activation token, and the readiness object; raw page
    # content never crosses either transport.
    return f"""
(() => {{
  let sampleStarted = null;
  try {{ sampleStarted = performance.now(); }} catch (_) {{}}
  const root = document.documentElement;
  const activationStateKey = Symbol.for(
    'com.slipstream.release-readiness.document-activation-v1'
  );
  let activationState = globalThis[activationStateKey];
  if (!activationState) {{
    activationState = {{active: false, root: null, token: null}};
    Object.defineProperty(globalThis, activationStateKey, {{value: activationState}});
    globalThis.addEventListener('pagehide', () => {{
      activationState.active = false;
    }});
  }}
  const tokenIsValid = Array.isArray(activationState.token)
    && activationState.token.length === {DOCUMENT_ACTIVATION_WORDS}
    && activationState.token.every(
      (word) => Number.isInteger(word) && word >= 0 && word <= {UINT32_MAX}
    );
  if (root && (
    !activationState.active
    || activationState.root !== root
    || !tokenIsValid
  )) {{
    activationState.root = root;
    activationState.token = Object.freeze(Array.from(
      crypto.getRandomValues(new Uint32Array({DOCUMENT_ACTIVATION_WORDS}))
    ));
    activationState.active = true;
  }}
  const documentSource = root ? root.outerHTML : '';
  const lowered = documentSource.toLowerCase();
  const signals = ({_readiness_expression(host)});
  signals.browser_error_hint = ({BROWSER_ERROR_HINT_EXPRESSION})({json.dumps(host == "xpersonatoy.com")});
  signals.document_diagnostics = ({DOCUMENT_DIAGNOSTICS_EXPRESSION});
  signals.transport_diagnostics = ({TRANSPORT_DIAGNOSTICS_EXPRESSION});
  const challengeDetected = {challenges}.some((marker) => lowered.includes(marker)) || signals.visible_challenge_marker === true;
  const denialDetected = {denials}.some((marker) => lowered.includes(marker));
  const documentBytes = new TextEncoder().encode(documentSource).length;
  // This measures collection inside the page, not WebDriver round-trip time
  // or JSON serialization, and is never used by readiness classification.
  let sampleDuration = null;
  try {{
    const elapsed = performance.now() - sampleStarted;
    if (sampleStarted !== null && Number.isFinite(elapsed) && elapsed >= 0)
      sampleDuration = Math.min(60000, Math.floor(elapsed));
  }} catch (_) {{}}
  signals.sample_duration_ms = sampleDuration;
  return {{
    challenge_detected: challengeDetected,
    denial_detected: denialDetected,
    document_activation_id: root ? activationState.token : null,
    document_bytes: documentBytes,
    signals
  }};
}})()
"""


def _run_chrome(
    host: str, executable: Path, uid: int, gid: int, *,
    failure_observation: dict[str, object] | None = None,
    runtime_observer: Callable[[], dict] | None = None,
) -> dict[str, object]:
    executable = executable.resolve(strict=True)
    environment, home = lifecycle._user_environment(uid)
    profile = Path(tempfile.mkdtemp(prefix="slipstream-release-chrome-"))
    chrome_stdout_path = profile / "chrome.stdout"
    chrome_stderr_path = profile / "chrome.stderr"
    launcher_stdout_path = profile / "launcher.stdout"
    launcher_stderr_path = profile / "launcher.stderr"
    plist_path = profile / "chrome-launch-agent.plist"
    label = (
        f"{chromium.CHROME_JOB_PREFIX}.live.{os.getpid()}."
        f"{profile.name.rsplit('-', 1)[-1]}"
    )
    launch: chromium.ChromeLaunch | None = None
    browser: chromium.ChromeProcess | None = None
    ownership = chromium.ChromeOwnership(set())
    bootstrap_started = False
    attempt_started = time.monotonic()
    observation_started: float | None = None
    finished = attempt_started
    outcome = "terminal_error"
    reason = "browser_start_failed"
    interactive_confirmation: InteractiveConfirmation | None = None
    failure_reason = reason
    failure: BaseException | None = None
    try:
        os.chown(profile, uid, gid)
        profile.chmod(0o700)
        application_bundle = chromium._launchservices_app_bundle(
            executable,
            profile,
            uid,
            gid,
        )
        executable = chromium._launchservices_executable(
            executable,
            application_bundle,
        )
        for path in (
            chrome_stdout_path,
            chrome_stderr_path,
            launcher_stdout_path,
            launcher_stderr_path,
        ):
            chromium._write_owner_private_file(path, b"", uid, gid)
        browser_command = _chrome_command(executable, profile)
        open_command = chromium._launchservices_open_command(
            application_bundle,
            browser_command,
            chrome_stdout_path,
            chrome_stderr_path,
        )
        payload = chromium._launchservices_launch_agent_payload(
            label,
            environment,
            home,
            open_command,
            launcher_stdout_path,
            launcher_stderr_path,
        )
        chromium._write_owner_private_file(
            plist_path,
            plistlib.dumps(payload, fmt=plistlib.FMT_XML, sort_keys=True),
            uid,
            gid,
        )
        bootstrap_started = True
        launch = chromium._bootstrap_chrome_launch_agent(uid, label, plist_path)
        browser = chromium._wait_for_owned_chrome_process(
            uid,
            executable,
            profile,
            ownership,
        )
        failure_reason = "devtools_unavailable"
        port = chromium._wait_for_devtools_port(profile, uid, timeout=10)
        failure_reason = "target_unavailable"
        targets = chromium._devtools_json(port, "/json/list")
        pages = [
            item
            for item in targets
            if isinstance(item, dict)
            and item.get("type") == "page"
            and item.get("url") == "about:blank"
        ]
        if len(pages) != 1 or not isinstance(pages[0].get("webSocketDebuggerUrl"), str):
            raise LiveSiteError("Chrome did not expose one clean page")
        debugger = pages[0]["webSocketDebuggerUrl"]
        failure_reason = "navigation_rejected"
        observation_started = time.monotonic()
        deadline = observation_started + SITES[host]["deadline_ms"] / 1000
        try:
            navigation = chromium._devtools_command(
                debugger,
                port,
                "Page.navigate",
                {"url": f"https://{host}/"},
                response_timeout=min(10.0, deadline - observation_started),
            )
        except TimeoutError:
            # A missing command response does not prove navigation failed.
            # Observe the same owned page within its original site deadline;
            # do not resend navigation or relax any readiness predicate.
            navigation = {}
            if failure_observation is not None:
                failure_observation["exception_class"] = "TimeoutError"
        if navigation.get("errorText") not in (None, ""):
            error_text = navigation.get("errorText")
            if failure_observation is not None and isinstance(error_text, str):
                token = re.match(r"net::ERR_[A-Z0-9_]{1,64}(?![A-Za-z0-9_])", error_text)
                if token:
                    failure_observation["net_error"] = token[0]
            raise LiveSiteError("Chrome rejected the HTTPS navigation")
        failure_reason = "browser_observation_failed"
        reason = failure_reason
        while time.monotonic() < deadline:
            observation_started_at = time.monotonic()
            remaining = deadline - observation_started_at
            if remaining <= 0:
                break
            try:
                evaluated = chromium._devtools_command(
                    debugger,
                    port,
                    "Runtime.evaluate",
                    {
                        "expression": _browser_evidence_expression(host),
                        "returnByValue": True,
                    },
                    response_timeout=min(2.0, remaining),
                ).get("result")
                evidence = (
                    evaluated.get("value") if isinstance(evaluated, dict) else None
                )
                observation_completed_at = time.monotonic()
            except (chromium.QualificationError, TimeoutError):
                # Navigation can replace the execution context and a bounded
                # DevTools request can time out. Neither authorizes a pass;
                # keep polling only inside the unchanged host deadline.
                interactive_confirmation = None
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    time.sleep(min(0.25, remaining))
                continue
            outcome, reason = _classify_browser_evidence(host, evidence)
            # A static app shell reaches readyState=complete before its JS has
            # rendered a useful interface. Keep polling until a fixed positive
            # signal, a fixed denial, or the site deadline. A challenge remains
            # non-passing but may resolve within the same bounded navigation.
            signals = evidence.get("signals") if isinstance(evidence, dict) else None
            document_activation_id = (
                _parse_document_activation_id(
                    evidence.get("document_activation_id")
                )
                if isinstance(evidence, dict)
                else None
            )
            outcome, reason, interactive_confirmation, should_stop = (
                _settle_observation(
                    outcome,
                    reason,
                    signals,
                    observation_started_at=observation_started_at,
                    observation_completed_at=observation_completed_at,
                    document_activation_id=document_activation_id,
                    interactive_confirmation=interactive_confirmation,
                    confirmation_deadline=deadline,
                )
            )
            if should_stop:
                break
            time.sleep(min(0.25, max(0.0, deadline - time.monotonic())))
        finished = time.monotonic()
    except BaseException as exc:
        failure = exc
        if failure_observation is not None and failure_reason == "navigation_rejected":
            if "net_error" not in failure_observation:
                name = type(exc).__name__
                failure_observation["exception_class"] = (
                    name if len(name) <= 64 and name.isidentifier() else "Exception"
                )
        finished = time.monotonic()
    finally:
        if failure is not None or outcome != "usable":
            _observe_runtime(failure_observation, runtime_observer)
        cleanup_failed = False
        profile_cleanup_safe = not bootstrap_started
        try:
            if launch is not None:
                chromium._stop_chrome_launch_agent(
                    launch,
                    uid=uid,
                    gid=gid,
                    executable=executable,
                    profile=profile,
                    ownership=ownership,
                    post_bootout_settle_time=5.0 if browser is None else 0.0,
                )
                profile_cleanup_safe = True
            elif bootstrap_started:
                partial_errors: list[BaseException] = []
                try:
                    chromium._wait_for_launch_agent_absence(f"gui/{uid}/{label}")
                except BaseException as exc:
                    partial_errors.append(exc)
                try:
                    chromium._stop_owned_chrome_processes(
                        uid,
                        executable,
                        profile,
                        ownership,
                        timeout=10.0,
                        settle_time=5.0,
                    )
                except BaseException as exc:
                    partial_errors.append(exc)
                if partial_errors:
                    raise LiveSiteError(
                        "partial Chrome bootstrap cleanup could not be verified"
                    ) from partial_errors[0]
                profile_cleanup_safe = True
        except BaseException:
            cleanup_failed = True
        if profile_cleanup_safe:
            try:
                chromium._remove_owned_profile(profile)
            except BaseException:
                cleanup_failed = True
        else:
            cleanup_failed = True
        if cleanup_failed:
            raise LiveSiteError("Chrome cleanup failed") from None
    # Worker teardown is verified but excluded from the navigation deadline.
    elapsed_ms = (
        round((finished - observation_started) * 1000)
        if observation_started is not None
        else 0
    )
    if failure is not None:
        outcome = "terminal_error"
        reason = failure_reason
    return {
        "browser": "chrome",
        "deadline_ms": SITES[host]["deadline_ms"],
        "elapsed_ms": elapsed_ms,
        "outcome": outcome,
        "reason": reason,
        "route": "slipstream_selected",
    }


def _wait_for_safaridriver_ready(driver_url: str, timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            lifecycle._assert_safaridriver_ready(driver_url)
            return
        except lifecycle.LifecycleError:
            time.sleep(0.2)
    raise LiveSiteError("SafariDriver did not become ready")


SAFARI_INVALID_EVIDENCE = "Safari returned invalid compact evidence"


def _decode_safari_evidence(value: object) -> dict[str, object]:
    if not isinstance(value, str):
        raise LiveSiteError(SAFARI_INVALID_EVIDENCE)
    try:
        evidence = json.loads(value)
    except json.JSONDecodeError:
        raise LiveSiteError(SAFARI_INVALID_EVIDENCE) from None
    if not isinstance(evidence, dict):
        raise LiveSiteError(SAFARI_INVALID_EVIDENCE)
    return evidence


def _is_safari_observation_timeout(error: lifecycle.LifecycleError) -> bool:
    return isinstance(error.__cause__, TimeoutError)


SAFARI_DOCUMENT_KINDS = frozenset({
    "about_blank", "other_about", "expected_https", "other_https",
    "expected_http", "other_http", "file", "data", "blob", "other",
})


def _safari_exception_class(error: BaseException) -> str:
    # Fixed vocabulary only; exception messages and user-defined names stay out.
    for cls in (TimeoutError, lifecycle.LifecycleError, LiveSiteError, OSError):
        if isinstance(error, cls):
            return cls.__name__
    return "Exception"


def _bounded_transport_diagnostics(value: object) -> dict[str, object] | None:
    if not isinstance(value, dict):
        return None

    def number(value: object, maximum: int = 16 * 1024 * 1024) -> int | None:
        return min(maximum, value) if type(value) is int and value >= 0 else None

    def boolean(value: object) -> bool | None:
        return value if type(value) is bool else None

    def timing(value: object) -> dict[str, object] | None:
        if not isinstance(value, dict):
            return None
        return {
            **{key: number(value.get(key)) for key in
               ("encoded_bytes", "decoded_bytes", "transfer_bytes")},
            **{key: number(value.get(key), 60_000) for key in
               ("response_end_ms", "dom_content_loaded_end_ms", "load_event_end_ms")},
        }

    def node(value: object) -> dict[str, object] | None:
        if not isinstance(value, dict):
            return None
        kind = value.get("kind")
        return {
            "ordinal": value.get("ordinal") if type(value.get("ordinal")) is int
                and 0 <= value["ordinal"] < 16 * 1024 * 1024 else None,
            "kind": kind if isinstance(kind, str) and kind in {"stylesheet", "script"} else None,
            **{key: boolean(value.get(key)) for key in
               ("in_body", "external", "same_origin", "async", "defer", "classic_script",
                "sheet_attached", "disabled", "media_matches", "observation_unavailable")},
            "timing": timing(value.get("timing")),
        }

    missing = value.get("missing_nodes")
    tail = value.get("tail_nodes")
    return {
        "navigation": timing(value.get("navigation")),
        **{key: number(value.get(key)) for key in
           ("resource_count", "node_count", "nodes_attempted", "nodes_observed", "nodes_unavailable",
            "stylesheets_observed", "stylesheets_attached",
            "external_scripts_observed", "external_scripts_with_timing")},
        **{key: boolean(value.get(key)) for key in ("resources_truncated", "nodes_truncated")},
        "missing_nodes": [node(row) for row in missing[:16] if isinstance(row, dict)]
            if isinstance(missing, list) else None,
        "missing_nodes_truncated": True if isinstance(missing, list) and len(missing) > 16
            else boolean(value.get("missing_nodes_truncated")),
        "last_scanned_node": node(value.get("last_scanned_node")),
        "tail_nodes": [node(row) for row in tail[-8:] if isinstance(row, dict)]
            if isinstance(tail, list) else None,
    }


def _bounded_browser_error_hint(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    allowed = {
        "state": {"observed", "not_applicable", "unavailable"},
        "scheme": {"http", "https", "about", "file", "data", "blob",
                   "safari_resource", "webkit_error", "other"},
        "reason": {"host_dns", "tls_handshake", "connection_lost", "timeout",
                   "offline", "https_only", "ambiguous", "unknown"},
    }
    hint = {
        **{key: value.get(key) if isinstance(value.get(key), str)
           and value[key] in choices else None for key, choices in allowed.items()},
        "text_truncated": value.get("text_truncated")
            if type(value.get("text_truncated")) is bool else None,
    }
    if (hint["state"] == "observed" and hint["scheme"] == "safari_resource"
            and hint["reason"] == "tls_handshake" and hint["text_truncated"] is False
            and "requested_page_host" in value and "server_host" in value):
        for key in ("requested_page_host", "server_host"):
            host = value[key]
            hint[key] = host if host in ("apex", "www", "other", "unknown") else "unknown"
    return hint


def _record_safari_observation(
    observation: dict[str, object] | None, stage: str, elapsed_ms: object,
    evidence: object = None,
) -> None:
    if observation is None:
        return
    progress = observation.setdefault("observations", {
        "attempted": 0, "completed": 0, "timeouts": 0, "first": None,
    })
    counter = {"pending": "attempted", "observed": "completed", "timeout": "timeouts"}.get(stage)
    if counter is not None:
        value = progress[counter]
        progress[counter] = min(1000, value + 1) if type(value) is int and value >= 0 else 1
    signals = evidence.get("signals") if isinstance(evidence, dict) else None
    signals = signals if isinstance(signals, dict) else {}
    diagnostics = signals.get("document_diagnostics")
    diagnostics = diagnostics if isinstance(diagnostics, dict) else {}
    def bounded_count(value: object) -> int | None:
        # Counts describe the current DOM, not bytes received over the network.
        return min(16 * 1024 * 1024, value) if type(value) is int and value >= 0 else None
    def choice(key: str, allowed: object) -> str | None:
        value = signals.get(key)
        return value if isinstance(value, str) and value in allowed else None
    context = {
        key: signals.get(key) if type(signals.get(key)) is bool else None
        for key in ("https", "secure_context", "host_matches")
    }
    snapshot = {
        "stage": stage,
        "elapsed_ms": max(0, min(60_000, elapsed_ms)) if type(elapsed_ms) is int else None,
        "document_kind": choice("document_kind", SAFARI_DOCUMENT_KINDS),
        "ready_state": choice("ready_state", {"loading", "interactive", "complete"}),
        "next_hop_protocol": choice("next_hop_protocol", ALLOWED_PROTOCOLS),
        "context": context,
        "document_bytes": bounded_count(evidence.get("document_bytes")) if isinstance(evidence, dict) else None,
        "sample_duration_ms": min(60_000, signals["sample_duration_ms"])
            if type(signals.get("sample_duration_ms")) is int
            and signals["sample_duration_ms"] >= 0 else None,
        **{key: bounded_count(signals.get(key))
           for key in ("body_text_length", "main_text_length", "app_text_length")},
        "document_diagnostics": {
            key: diagnostics.get(key) if type(diagnostics.get(key)) is bool else None
            for key in ("body_present", "body_display_none", "body_visibility_hidden",
                        "body_opacity_nonpositive", "body_rect_positive")
        },
        "browser_error_hint": _bounded_browser_error_hint(signals.get("browser_error_hint")),
        "transport_diagnostics": _bounded_transport_diagnostics(signals.get("transport_diagnostics")),
        **{key: signals.get(key) if type(signals.get(key)) is bool else None
           for key in ("dom_content_loaded", "response_started", "response_complete",
                       "visible_body", "visible_app", "preloader_visible")},
    }
    observation["context"] = context
    if stage == "observed" and progress["first"] is None:
        progress["first"] = snapshot
    if stage == "observed":
        # Keep its own timestamp: a later timeout is not a fresh observation of
        # this DOM, but must not erase the last evidence we actually collected.
        progress["last_observed"] = snapshot
    progress["final"] = snapshot


class _OwnedSocksWindow:
    """Store one independent passive window in the observation that owns it."""

    def __init__(self, details: dict[str, object]) -> None:
        self.details = details
        self.stack = ExitStack()
        self.observer = None

    def prepare(self, *, curl_control: bool = False) -> None:
        try:
            self.observer = self.stack.enter_context(
                live_site_socks_observation.observe_owned_socks(curl_control=curl_control)
            )
        except Exception:
            self.details["owned_socks"] = {"state": "unavailable"}
            return
        self._require_confirmed_cleanup(self.observer.report())

    def _require_confirmed_cleanup(self, report: dict) -> None:
        if report.get("reason") == "cleanup_unconfirmed":
            self.details["owned_socks"] = report
            raise LiveSiteError("Could not confirm termination of the owned diagnostic process")

    def begin_navigation(self) -> None:
        if self.observer is not None:
            try:
                self.observer.begin_navigation()
            except Exception:
                self.details["owned_socks"] = {"state": "unavailable"}

    def close(self) -> None:
        observer, self.observer = self.observer, None
        if observer is None:
            return
        try:
            self.stack.close()
            report = observer.report()
        except Exception:
            report = {"state": "unavailable"}
        if "owned_socks" not in self.details:
            self.details["owned_socks"] = report
        self._require_confirmed_cleanup(report)


def _run_safari(
    host: str, driver_url: str, uid: int, *,
    startup_diagnostics: list[dict[str, object]] | None = None,
    failure_observation: dict[str, object] | None = None,
    runtime_observer: Callable[[], dict] | None = None,
    owned_transport: _OwnedSocksWindow | None = None,
) -> dict[str, object]:
    session_id = None
    safari_pid = None
    outcome = "terminal_error"
    reason = "driver_unavailable"
    failure_reason = reason
    attempt_started = time.monotonic()
    observation_started: float | None = None
    finished = attempt_started
    failure: BaseException | None = None
    creation_attempted = False
    try:
        _wait_for_safaridriver_ready(driver_url)
        failure_reason = "browser_process_conflict"
        lifecycle._assert_no_safari_process(uid, host)
        failure_reason = "session_create_failed"
        creation_attempted = True
        created = lifecycle._webdriver_request(
            driver_url,
            "POST",
            "/session",
            {
                "capabilities": {
                    "alwaysMatch": {
                        "browserName": "safari",
                        # The live gate itself must observe incomplete and
                        # challenge documents. "normal" blocks that poll
                        # until load completes; this changes only WebDriver's
                        # return condition, not the fixed observation window
                        # or its strict pass criteria.
                        "pageLoadStrategy": "none",
                    }
                }
            },
        )
        value = created.get("value")
        session_id = value.get("sessionId") if isinstance(value, dict) else None
        session_id = session_id or created.get("sessionId")
        if not isinstance(session_id, str) or not session_id:
            raise LiveSiteError("SafariDriver did not create a clean session")
        failure_reason = "browser_process_unavailable"
        safari_pid = lifecycle._wait_for_safari_process(uid, host)
        encoded = urllib.parse.quote(session_id, safe="")
        deadline = int(SITES[host]["deadline_ms"])
        failure_reason = "session_configuration_failed"
        lifecycle._webdriver_request(
            driver_url,
            "POST",
            f"/session/{encoded}/timeouts",
            {"pageLoad": deadline, "script": min(deadline, 10_000)},
        )
        # The protected runner and WebDriver session are both fresh. Deleting
        # cookies while Safari is still on about:blank has no origin and makes
        # SafariDriver reject or stall an otherwise valid clean session.
        failure_reason = "navigation_rejected"
        if failure_observation is not None:
            failure_observation["navigation"] = {"stage": "request_started"}
        if owned_transport is not None:
            if failure_observation is not None:
                failure_observation["pre_navigation_status"] = live_site_runtime_observation.pre_navigation_status(
                    lifecycle.STATUS_PATH
                )
            owned_transport.begin_navigation()
        observation_started = time.monotonic()
        absolute_deadline = observation_started + deadline / 1000
        try:
            lifecycle._webdriver_request(
                driver_url,
                "POST",
                f"/session/{encoded}/url",
                {"url": f"https://{host}/"},
                timeout=deadline / 1000 + 5,
            )
        except BaseException as exc:
            if failure_observation is not None:
                timed_out = isinstance(exc, TimeoutError) or (
                    isinstance(exc, lifecycle.LifecycleError)
                    and _is_safari_observation_timeout(exc)
                )
                failure_observation["navigation"] = {
                    "stage": "response_timeout" if timed_out else "request_failed",
                    "exception_class": _safari_exception_class(exc),
                }
            raise
        if failure_observation is not None:
            failure_observation["navigation"] = {"stage": "response_received"}
        failure_reason = "browser_observation_failed"
        reason = failure_reason
        interactive_confirmation: InteractiveConfirmation | None = None
        while time.monotonic() < absolute_deadline:
            # A successful decode may still leave the current document pending.
            # Reset before each later WebDriver request so an HTTP/timeout
            # failure is not mislabeled as a prior serialization failure.
            failure_reason = "browser_observation_failed"
            try:
                observation_started_at = time.monotonic()
                remaining = absolute_deadline - observation_started_at
                if remaining <= 0:
                    break
                _record_safari_observation(
                    failure_observation, "pending",
                    round((observation_started_at - observation_started) * 1000),
                )
                serialized_evidence = lifecycle._webdriver_request(
                    driver_url,
                    "POST",
                    f"/session/{encoded}/execute/sync",
                    {
                        "script": (
                            "return JSON.stringify("
                            f"{_browser_evidence_expression(host)}"
                            ");"
                        ),
                        "args": [],
                    },
                    timeout=min(2.0, remaining),
                ).get("value")
                observation_completed_at = time.monotonic()
            except lifecycle.LifecycleError as exc:
                if not _is_safari_observation_timeout(exc):
                    _record_safari_observation(
                        failure_observation, "request_failed",
                        round((observation_started_at - observation_started) * 1000),
                    )
                    raise
                interactive_confirmation = None
                remaining = absolute_deadline - time.monotonic()
                _record_safari_observation(
                    failure_observation, "timeout",
                    round((absolute_deadline - remaining - observation_started) * 1000),
                )
                if remaining > 0:
                    time.sleep(min(0.25, remaining))
                continue
            failure_reason = "readiness_signals_invalid"
            try:
                evidence = _decode_safari_evidence(serialized_evidence)
            except BaseException:
                _record_safari_observation(
                    failure_observation, "invalid",
                    round((observation_completed_at - observation_started) * 1000),
                )
                raise
            outcome, reason = _classify_browser_evidence(host, evidence)
            signals = evidence.get("signals") if isinstance(evidence, dict) else None
            _record_safari_observation(
                failure_observation, "observed",
                round((observation_completed_at - observation_started) * 1000), evidence,
            )
            document_activation_id = (
                _parse_document_activation_id(
                    evidence.get("document_activation_id")
                )
                if isinstance(evidence, dict)
                else None
            )
            outcome, reason, interactive_confirmation, should_stop = (
                _settle_observation(
                    outcome,
                    reason,
                    signals,
                    observation_started_at=observation_started_at,
                    observation_completed_at=observation_completed_at,
                    document_activation_id=document_activation_id,
                    interactive_confirmation=interactive_confirmation,
                    confirmation_deadline=absolute_deadline,
                )
            )
            if should_stop:
                break
            time.sleep(min(0.25, max(0.0, absolute_deadline - time.monotonic())))
        finished = time.monotonic()
    except BaseException as exc:
        failure = exc
        finished = time.monotonic()
    finally:
        cleanup: list[BaseException] = []
        if owned_transport is not None:
            try:
                owned_transport.close()
            except BaseException as exc:
                cleanup.append(exc)
        if failure is not None or outcome != "usable":
            _observe_runtime(failure_observation, runtime_observer)
        if session_id:
            try:
                encoded = urllib.parse.quote(session_id, safe="")
                lifecycle._webdriver_request(
                    driver_url, "DELETE", f"/session/{encoded}", timeout=10
                )
            except BaseException as exc:
                cleanup.append(exc)
        if safari_pid is not None:
            try:
                lifecycle._stop_owned_safari_process(safari_pid, uid, host)
            except BaseException as exc:
                cleanup.append(exc)
        cleanup_verified = False
        if creation_attempted:
            try:
                lifecycle._assert_no_safari_process(uid, host)
                cleanup_verified = not cleanup
            except BaseException as exc:
                cleanup.append(exc)
        if startup_diagnostics is not None and len(startup_diagnostics) < len(SITES):
            startup_diagnostics.append({
                "stage": failure_reason if failure is not None else "complete",
                "error": lifecycle.webdriver_failure_details(failure),
                "setup_ms": max(0, min(300_000, round(
                    ((observation_started if observation_started is not None else finished)
                     - attempt_started) * 1000
                ))),
                "session_id_observed": isinstance(session_id, str) and bool(session_id),
                "pid_observed": safari_pid is not None,
                "cleanup_verified": cleanup_verified,
                "cleanup_error": lifecycle.webdriver_failure_details(
                    cleanup[0] if cleanup else None
                ),
            })
        if cleanup:
            raise LiveSiteError("Safari cleanup failed") from (failure or cleanup[0])
    # Session teardown is verified but excluded from the navigation deadline.
    elapsed_ms = (
        round((finished - observation_started) * 1000)
        if observation_started is not None
        else 0
    )
    if failure is not None:
        outcome = "terminal_error"
        reason = failure_reason
    return {
        "browser": "safari",
        "deadline_ms": SITES[host]["deadline_ms"],
        "elapsed_ms": elapsed_ms,
        "outcome": outcome,
        "reason": reason,
        "route": "slipstream_selected",
    }


def _control_route(
    host: str, route: str, *,
    observe_socks: bool = False,
    failure_observation: dict[str, object] | None = None,
    runtime_observer: Callable[[], dict] | None = None,
) -> str:
    command = [
        "/usr/bin/curl",
        "--location",
        "--silent",
        "--show-error",
        "--connect-timeout",
        "8",
        "--max-time",
        "20",
        "--ignore-content-length",
        "--max-filesize",
        str(CONTROL_MAX_BYTES),
        "--range",
        f"0-{CONTROL_MAX_BYTES - 1}",
        "--write-out",
        "\n__SLIPSTREAM_STATUS__:%{http_code}",
    ]
    if route == "owned_geph":
        command.extend(("--socks5-hostname", "127.0.0.1:9954"))
    command.append(f"https://{host}/")
    with ExitStack() as cleanup:
        if observe_socks and host == "xpersonatoy.com" and route == "owned_geph" and failure_observation is not None:
            # The Safari window is already closed. Observe only this existing
            # control request, with its original curl flags and deadline.
            window = _OwnedSocksWindow(failure_observation)
            cleanup.callback(window.close)
            window.prepare(curl_control=True)
            window.begin_navigation()
        result = subprocess.run(command, capture_output=True, check=False)
    _observe_runtime(failure_observation, runtime_observer)
    status_marker = b"\n__SLIPSTREAM_STATUS__:"
    marker_present = status_marker in result.stdout
    body = result.stdout.rsplit(status_marker, 1)[0] if marker_present else b""
    # macOS curl 8.7.1 can report its HTTP/2 size cap as receive error 56,
    # rather than 63. Accept only the exact local diagnostic AND the full
    # requested prefix. An ordinary reset/EOF, mixed stderr or short response
    # remains unavailable. This is a bounded control, not browser readiness.
    h2_size_limit = (
        result.returncode == 56
        and marker_present
        and len(body) == CONTROL_MAX_BYTES
        and isinstance(result.stderr, bytes)
        and re.fullmatch(
            rb"curl: \(56\) Exceeded the maximum allowed file size \("
            + str(CONTROL_MAX_BYTES).encode("ascii")
            + rb"\) with " + str(CONTROL_MAX_BYTES).encode("ascii")
            + rb" bytes\r?\n?",
            result.stderr,
        ) is not None
    )
    if failure_observation is not None:
        # Keep only scalar facts already returned by this one curl call. Its
        # body and stderr can contain URLs, cookies or credentials.
        status_bytes = result.stdout.rsplit(status_marker, 1)[-1].strip() if marker_present else b""
        http_status = int(status_bytes) if re.fullmatch(rb"[0-9]{3}", status_bytes) else None
        category = "size_limit" if h2_size_limit else {
            5: "proxy_dns", 6: "host_dns", 7: "connect", 28: "timeout",
            35: "tls_handshake", 60: "tls_certificate",
            52: "empty_reply", 55: "send", 56: "receive", 97: "proxy_handshake",
        }.get(result.returncode)
        if category is None:
            category = (
                "curl_error" if result.returncode not in (0, 63)
                else "status_missing" if not marker_present
                else "status_invalid" if http_status in (None, 0)
                else "size_limit" if result.returncode == 63
                else "completed"
            )
        failure_observation.update({
            "curl_exit_code": result.returncode,
            "http_status": http_status,
            "status_marker_present": marker_present,
            "category": category,
        })
    if (result.returncode not in (0, 63) and not h2_size_limit) or not marker_present:
        return "unavailable"
    body, code_bytes = result.stdout.rsplit(status_marker, 1)
    try:
        code = code_bytes.strip().decode("ascii")
    except UnicodeDecodeError:
        return "unavailable"
    if not code.isdigit() or int(code) == 0:
        return "unavailable"
    lowered = body.decode("utf-8", errors="replace").casefold()
    all_denials = tuple(marker for site in SITES.values() for marker in site["denials"])
    if any(marker in lowered for marker in all_denials):
        return "denial"
    if any(marker in lowered for marker in CHALLENGE_MARKERS) or int(code) in {
        401,
        407,
        429,
    }:
        return "challenge"
    if 200 <= int(code) < 400 and len(body) >= MIN_DOCUMENT_BYTES:
        return "usable"
    return "origin_error"


def _system_proxy_control_snapshot() -> tuple[dict[str, object], bytes | None]:
    """Read proxy enable flags at every scope; never retain addresses in evidence."""
    keys = {
        "HTTPEnable": "http", "HTTPSEnable": "https", "SOCKSEnable": "socks",
        "ProxyAutoConfigEnable": "auto_config",
        "ProxyAutoDiscoveryEnable": "auto_discovery",
    }
    unavailable = {"state": "unavailable", **{key: None for key in keys.values()}}
    try:
        result = subprocess.run(
            ("/usr/sbin/scutil", "--proxy"), capture_output=True, check=False,
            timeout=3,
        )
        if (
            result.returncode != 0 or result.stderr
            or not isinstance(result.stdout, bytes)
            or len(result.stdout) > 16 * 1024
        ):
            return unavailable, None
        lines = [line.strip() for line in result.stdout.decode("utf-8").splitlines()
                 if line.strip()]
        if not lines or lines[0] != "<dictionary> {":
            return unavailable, None
        flags = {key: False for key in keys.values()}
        depth = 1
        for index, line in enumerate(lines[1:], 1):
            if line == "}":
                depth -= 1
                if depth < 0 or (depth == 0 and index != len(lines) - 1):
                    return unavailable, None
                continue
            if depth <= 0:
                return unavailable, None
            field = re.fullmatch(r"([^:{}]+?)\s+:\s+(.*)", line)
            if field is None:
                return unavailable, None
            key, value = field[1].strip(), field[2].strip()
            if key in keys:
                if value not in {"0", "1"}:
                    return unavailable, None
                flags[keys[key]] = flags[keys[key]] or value == "1"
            elif value in {"<dictionary> {", "<array> {"}:
                depth += 1
                if depth > 16:
                    return unavailable, None
            elif not value or value.startswith("<") or value.endswith("{"):
                return unavailable, None
        if depth != 0:
            return unavailable, None
        # Missing enable keys mean disabled in a valid scutil proxy dictionary.
        # Keep raw bytes only for in-memory before/after equality, never JSON.
        return {"state": "enabled" if any(flags.values()) else "disabled", **flags}, result.stdout
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        return unavailable, None


def _system_without_slipstream_snapshot(
    runner: pf.PfctlRunner, system: lifecycle.SystemRunner, before: pf.PfSnapshot,
) -> tuple[dict[str, object], bytes | None]:
    snapshot: dict[str, object] = {
        "state": "unavailable", "daemon_job": "unavailable",
        "owned_install_state": "unavailable", "owned_anchors": "unavailable",
        "pf_matches_preflight": None, "pf_enabled": None,
        "system_proxy": {"state": "unavailable"},
    }
    try:
        job = system.run(
            ("/bin/launchctl", "print", lifecycle.LAUNCHD_LABEL),
            check=False, timeout=3,
        )
        if job.returncode == 0:
            snapshot["daemon_job"] = "present"
            return snapshot, None
        if (
            job.returncode != 113 or not isinstance(job.stdout, str)
            or not isinstance(job.stderr, str)
            or len(job.stdout) + len(job.stderr) > 4096
        ):
            return snapshot, None
        detail = "\n".join(part.strip() for part in (job.stdout, job.stderr) if part.strip())
        if re.fullmatch(
            r'(?:Bad request\.\n)?Could not find service '
            r'(?:"dev\.slipstream\.tproxy"|dev\.slipstream\.tproxy) in domain for system',
            detail,
        ) is None:
            return snapshot, None
        snapshot["daemon_job"] = "absent"
        lifecycle._assert_clean_install_state(runner)
        pf._assert_empty_anchor(runner, pf.SENTINEL_ANCHOR)
        snapshot["owned_install_state"] = "absent"
        snapshot["owned_anchors"] = "empty"
        current = pf._pf_snapshot(runner)
        if type(current.enabled) is not bool:
            return snapshot, None
        snapshot["pf_enabled"] = current.enabled
        snapshot["pf_matches_preflight"] = False
        pf._assert_same_snapshot(before, current)
        snapshot["pf_matches_preflight"] = True
        proxy, signature = _system_proxy_control_snapshot()
        snapshot["system_proxy"] = proxy
        if proxy["state"] != "disabled":
            return snapshot, None
        snapshot["state"] = "verified"
        return snapshot, signature
    except Exception:
        # A failed inspection never proves absence and never exposes raw output.
        return snapshot, None


def _run_system_without_slipstream_control(
    runner: pf.PfctlRunner, system: lifecycle.SystemRunner, before: pf.PfSnapshot,
    driver_url: str, uid: int, observation: dict[str, object],
) -> None:
    observation.update({
        "state": "unavailable", "reason": "before_guard_unavailable",
        "limitations": ["external_vpn_unobserved", "external_routing_unobserved",
                        "ordered_pair_may_share_network_cache"],
    })
    initial, initial_proxy = _system_without_slipstream_snapshot(runner, system, before)
    observation["before"] = initial
    if initial["state"] != "verified":
        return
    browser_observation: dict[str, object] = {}
    startup: list[dict[str, object]] = []
    observation["safari"] = browser_observation
    observation["startup"] = startup
    observation["reason"] = "browser_execution_failed"
    completed = False
    try:
        result = _run_safari(
            "xpersonatoy.com", driver_url, uid,
            startup_diagnostics=startup, failure_observation=browser_observation,
        )
        # This separate diagnostic is not a schema-2 selected-route result.
        observation["browser"] = {
            key: result[key] for key in
            ("browser", "deadline_ms", "elapsed_ms", "outcome", "reason")
        }
        completed = True
    finally:
        # _run_safari owns fresh-session cleanup. Its cleanup exceptions must
        # propagate to run_gate's existing finally, even for this diagnostic.
        final, final_proxy = _system_without_slipstream_snapshot(runner, system, before)
        observation["after"] = final
        unchanged = initial_proxy == final_proxy if final_proxy is not None else None
        observation["proxy_unchanged"] = unchanged
        if completed:
            if final["state"] == "verified" and unchanged is True:
                observation["state"] = "observed"
                observation["reason"] = ""
            else:
                observation["reason"] = "after_guard_unavailable"


def run_gate(
    app_bundle: Path, chrome: Path, driver_url: str, *,
    startup_diagnostics: list[dict[str, object]] | None = None,
    failure_observations: list[dict[str, object]] | None = None,
) -> tuple[dict, int]:
    failure_stage = "require_protected_ci"
    try:
        _require_protected_ci()
        failure_stage = "pf_runner"
        runner = pf.PfctlRunner()
        failure_stage = "preflight"
        before, uid, gid = lifecycle._preflight(runner)
        failure_stage = "packaged_app_target"
        target = lifecycle.packaged_app_target(app_bundle)
        failure_stage = "system_runner"
        system = lifecycle.SystemRunner(target)
    except BaseException as failure:
        failure_name = type(failure).__name__
        if len(failure_name) > 64 or not failure_name.isidentifier():
            failure_name = "Exception"
        raise LiveSiteError(
            f"live-site execution failed at {failure_stage} ({failure_name})"
        ) from None
    results: list[dict[str, object]] = []
    failure: BaseException | None = None
    baseline_observation = None
    owned_transport = None
    try:
        if failure_observations is not None and len(failure_observations) < len(SITES):
            baseline_observation = {
                "host": "xpersonatoy.com", "safari": {}, "chrome": {}, "controls": {},
                "system_without_slipstream": {},
            }
            failure_observations.append(baseline_observation)
            failure_stage = "system_without_slipstream:xpersonatoy.com"
            _run_system_without_slipstream_control(
                runner, system, before, driver_url, uid,
                baseline_observation["system_without_slipstream"],
            )
            # Prepare the passive reader before the app or its routes are installed.
            failure_stage = "prepare_owned_socks"
            owned_transport = _OwnedSocksWindow(baseline_observation["safari"])
            owned_transport.prepare()
        failure_stage = "install"
        system.run(target.install_command)
        failure_stage = "wait_for_active"
        lifecycle._wait_for_status("active", timeout=90)
        failure_stage = "assert_anchor_active"
        lifecycle._assert_anchor_active(runner)
        for host in SITES:
            observation = None
            safari_kwargs = {}
            chrome_kwargs = {}
            if startup_diagnostics is not None:
                safari_kwargs["startup_diagnostics"] = startup_diagnostics
            if baseline_observation is not None and host == "xpersonatoy.com":
                observation = baseline_observation
            elif failure_observations is not None and len(failure_observations) < len(SITES):
                observation = {"host": host, "safari": {}, "chrome": {}, "controls": {}}
                failure_observations.append(observation)
            if observation is not None:
                safari_kwargs["failure_observation"] = observation["safari"]
                chrome_kwargs["failure_observation"] = observation["chrome"]
                if host == "xpersonatoy.com":
                    safari_kwargs["owned_transport"] = owned_transport
                # Sample only after a failed browser operation, before its
                # cleanup can erase a disappearing owned listener. Never wait
                # for readiness or change this one-navigation result.
                runtime_observer = lambda: live_site_runtime_observation.capture(
                    uid, lifecycle.STATUS_PATH, host=host,
                )
                safari_kwargs["runtime_observer"] = runtime_observer
                chrome_kwargs["runtime_observer"] = runtime_observer
            failure_stage = f"safari:{host}"
            safari = _run_safari(host, driver_url, uid, **safari_kwargs)
            failure_stage = f"chrome:{host}"
            chrome_result = _run_chrome(host, chrome, uid, gid, **chrome_kwargs)
            browsers = (safari, chrome_result)
            usable = all(item["outcome"] == "usable" for item in browsers)
            controls = {"direct": "not_needed", "owned_geph": "not_needed"}
            result = "usable" if usable else "terminal_error"
            if not usable:
                failure_stage = f"controls:{host}"
                controls = {}
                for route in ("direct", "owned_geph"):
                    control_kwargs = {}
                    if observation is not None:
                        observation["controls"][route] = {}
                        control_kwargs["failure_observation"] = observation["controls"][route]
                        if route == "owned_geph":
                            control_kwargs["runtime_observer"] = runtime_observer
                            if host == "xpersonatoy.com" and safari["outcome"] != "usable":
                                control_kwargs["observe_socks"] = True
                    controls[route] = _control_route(host, route, **control_kwargs)
                if set(controls.values()) == {"unavailable"}:
                    result = "inconclusive"
            results.append(
                {
                    "browsers": list(browsers),
                    "controls": controls,
                    "host": host,
                    "result": result,
                }
            )
    except BaseException as exc:
        failure = exc
    finally:
        cleanup_failed = False
        if owned_transport is not None:
            try:
                owned_transport.close()
            except BaseException:
                cleanup_failed = True
        try:
            if lifecycle._fallback_uninstall(system, runner, target):
                cleanup_failed = True
        except BaseException:
            cleanup_failed = True
        try:
            lifecycle._assert_clean_install_state(runner)
        except BaseException:
            cleanup_failed = True
        try:
            pf._assert_same_snapshot(before, pf._pf_snapshot(runner))
        except BaseException:
            cleanup_failed = True
    if cleanup_failed:
        raise LiveSiteError("live-site cleanup failed") from None
    if failure is not None:
        failure_name = type(failure).__name__
        if len(failure_name) > 64 or not failure_name.isidentifier():
            failure_name = "Exception"
        raise LiveSiteError(
            f"live-site execution failed at {failure_stage} ({failure_name})"
        ) from None
    if any(item["result"] == "terminal_error" for item in results):
        overall = "failed"
    elif any(item["result"] == "inconclusive" for item in results):
        overall = "inconclusive"
    elif len(results) == len(SITES):
        overall = "passed"
    else:
        overall = "failed"
    exit_status = {"passed": 0, "failed": 1, "inconclusive": 2}[overall]
    report = {
        "schema_version": SCHEMA_VERSION,
        "harness": "safari_chrome_live_sites",
        "harness_exit_status": exit_status,
        "result": overall,
        "sites": results,
    }
    return report, exit_status


def _write_failure_report(path: Path | None, report: dict) -> None:
    if path is None:
        return
    try:
        path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except Exception as exc:
        # Optional observation persistence cannot replace the gate verdict or
        # its original exception. Never print a path or exception message.
        name = type(exc).__name__
        warning = {
            "warning": "optional_report_write_failed",
            "report": "failure",
            "exception_class": name if len(name) <= 64 and name.isidentifier() else "Exception",
        }
        try:
            print(json.dumps(warning, sort_keys=True), file=sys.stderr)
        except Exception:
            pass


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--app-bundle", type=Path, required=True)
    parser.add_argument("--chrome-executable", type=Path, required=True)
    parser.add_argument("--safaridriver-url", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--safari-startup-report", type=Path)
    parser.add_argument("--failure-report", type=Path)
    args = parser.parse_args()
    startup_diagnostics: list[dict[str, object]] = []
    failure_observations: list[dict[str, object]] = []
    try:
        kwargs = (
            {"startup_diagnostics": startup_diagnostics}
            if args.safari_startup_report is not None else {}
        )
        if args.failure_report is not None:
            kwargs["failure_observations"] = failure_observations
        report, exit_status = run_gate(
            args.app_bundle, args.chrome_executable, args.safaridriver_url, **kwargs
        )
    finally:
        _write_failure_report(args.failure_report, {
            "schema_version": 1,
            "harness": "live_site_failure_observation",
            "sites": failure_observations,
        })
        if args.safari_startup_report is not None:
            args.safari_startup_report.write_text(json.dumps({
                "schema_version": 1,
                "harness": "safari_startup_observation",
                "attempts": startup_diagnostics,
            }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    args.output.write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return exit_status


if __name__ == "__main__":
    raise SystemExit(main())
