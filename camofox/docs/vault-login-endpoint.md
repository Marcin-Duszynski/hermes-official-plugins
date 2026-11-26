# Camofox service: atomic vault login and credential-tainted tabs

Contract between camofox-browser (the service) and the Hermes Camofox plugin (the client), version 1.
Both sides are implemented: the Hermes plugin here, the service in `third_party/camofox-login-service`
(an overlay on pinned camofox-browser v1.19.0, deployed by `deploy/camofox-login`).

**Goal:** a saved password reaches the login form without ever travelling inside page JavaScript, and
afterwards nothing the agent can call on that tab (page scripts, screenshots, DOM values) reads it back.

## 1. Advertise the capability

`GET /health` adds a `capabilities` array:

```json
{"ok": true, "capabilities": ["vault-login", "vault-inspect"]}
```

`vault-login` means both the endpoint below and the taint rules in section 3; `vault-inspect` the
server-side inspection in section 2b. Hermes re-reads
`/health` at most once a minute. Without the capability, a Hermes profile with
`browser.camofox.strict_vault: true` refuses to fill at all; it never falls back to `/evaluate`.

## 2. `POST /tabs/:tabId/vault-login`

Same authentication as the other tab routes (`Authorization: Bearer <CAMOFOX_API_KEY>`). Request:

```json
{
  "userId": "hermes_ab12cd34ef",
  "origin": "https://login.example.com",
  "fields": [
    {"selector": "[data-hermes-vault-slot-1f2e3d4c5b6a7980=\"0\"]", "value": "jane@example.com", "role": "identifier"},
    {"selector": "[data-hermes-vault-slot-1f2e3d4c5b6a7980=\"1\"]", "value": "<password>", "role": "password"}
  ],
  "submit": true
}
```

- `origin`: the exact origin (scheme://host[:port]) Hermes checked against the saved item.
- `fields[].selector`: the stamp Hermes's inspection put on the control, exactly
  `[data-hermes-vault-slot-<hex nonce>="<index>"]`; anything else (free CSS, `text=`/`xpath=` engines)
  is `400 bad_request`. It must match inside open shadow roots too (Playwright's CSS engine does).
- `fields[].role`: `identifier`, `password`, `payment`, `address` or `otp`. Informational; a server may
  use it to pick how it submits.
- `submit`: `true` for a login, `false` for card/address/one-time-code fills.

The service, in this order:

1. Find the tab, owned by `userId`. Missing → `404 {"ok": false, "error": "tab_not_found"}`. A session
   recording a Playwright trace (which would capture the filled DOM) → `409 tracing_active`.
2. Compare `new URL(page.url()).origin` with `origin`, exactly (no parent domain, no wildcard).
   Different → `409 {"ok": false, "error": "origin_mismatch"}`, nothing written.
3. Mark the tab credential-tainted (section 3). Do this before writing anything, so a failure halfway
   still leaves the tab tainted.
4. For each field: `page.locator(selector)` must match exactly one `<input>`/`<select>`; else
   `422 {"ok": false, "error": "field_not_found"}`. Write it with `locator.fill(value)` (`selectOption`
   for a select), then check `locator.inputValue() === value`; a mismatch →
   `422 {"ok": false, "error": "value_rejected"}`.
5. Remove every `data-hermes-vault-slot-*` attribute from the page (and open shadow roots).
6. If `submit`: submit the form that holds the password field (`form.requestSubmit()`, else press Enter
   in the password field) and wait for the navigation or network idle, up to 15 s. A timeout is not an
   error: report the URL the tab is on.
7. Best effort: clear the values of the filled controls that are still attached after the submit.
8. Answer `200 {"ok": true, "url": "<page.url() now>"}`.

Rules for every path:

- The response never contains a value, a selector match's text, or page content. Errors use only the
  fixed codes in the table below.
- Never log the request body, never put a value in an exception message, never write it to disk.
- Do not answer with a redirect: Hermes refuses redirects on this route and reports a failure.
- One request at a time per tab; a second concurrent call gets `409 {"error": "busy"}`.

| code | status | meaning |
|---|---|---|
| `tab_not_found` | 404 | no such tab for this user |
| `origin_mismatch` | 409 | the page is not on `origin`; nothing written |
| `busy` | 409 | another vault-login runs on this tab |
| `tracing_active` | 409 | the session records a Playwright trace |
| `field_not_found` | 422 | a selector matched zero or several controls |
| `value_rejected` | 422 | a control did not keep the value written |
| `bad_request` | 400 | malformed body |

## 2b. `POST /tabs/:tabId/vault-inspect`

A tainted tab refuses page scripts, yet a retry after a failed login (or a one-time-code page after the
submit) needs the form inspected again. Request `{"userId": "...", "nonce": "<8-32 lowercase hex>"}`;
anything else is `400 bad_request`. The service runs Hermes's own control inspection
(`agent/vault_login_classifier.py` `_LOGIN_CONTROL_INSPECTION_JS_TEMPLATE`, copied verbatim; a Hermes test
keeps the copies equal) with that nonce and answers `{"ok": true, "controls": [...]}`: type, name/id,
label text, autocomplete, form index and max length per control, the controls stamped
`data-hermes-vault-slot-<nonce>`. It never returns a value. Allowed on tainted tabs.

Hermes reads the page origin for its exact-origin check from `GET /tabs` (the tab's `url`, the browser's
own record), not from a page script, so the check also answers on a tainted tab; `vault-login` re-checks
the origin before writing.

## 3. Credential-tainted tabs

From step 3 above until the tab is closed (`DELETE /tabs/:id`, `DELETE /sessions/:userId`, or a
browser restart), the tab is tainted. Navigating inside the tab does not clear it: a single-page app
can keep the password in memory after the submit. On a tainted tab:

- Default deny: only navigation and input routes pass (`navigate`, `click`, `type`, `press`, `scroll`,
  `back`, `forward`, `refresh`, `wait`, `select`, `activate`, `viewport`, `mouse-wheel`, `drag`,
  `vault-login`, `vault-inspect`, `GET snapshot`, `GET links`, `GET stats`, `DELETE` the tab). Everything else under
  `/tabs/:id/`, `evaluate` and `screenshot` included (also `ax`, `actionables`, `extract`,
  `init-script`, `images`, `downloads`, ...), answers `423 {"ok": false, "error": "credential_tainted"}`.
- `GET /tabs/:id/snapshot` (and the legacy `GET /snapshot?targetId=`) still works, but every form
  control's value is replaced by `«masked»` in the accessibility text (textbox, searchbox, combobox,
  spinbutton), not only password fields, and every `value` in the page-structure data is masked.
- `GET /tabs` lists the tab with `"vaultTainted": true`, so a restarted Hermes that adopts the tab
  treats it as tainted too.
- Clicking, typing, scrolling, pressing keys and navigating keep working: the logged-in session is
  meant to be usable.

## 4. What Hermes does on its side

Hermes keeps its own taint set per tab (it does not rely on the service alone) and, on a tainted tab,
refuses `browser_console`, `browser_vision` (the screenshot route) and `browser_get_images`, and masks
form-control values in every snapshot it returns. It marks the tab before it sends the request.

## 5. Out of scope for this contract

Running the service as a separate OS user and keeping its API key unreadable by the agent's user is
what makes this a boundary against an agent that can run code; the contract alone keeps the password
out of the model's normal output. Cookie import/export must keep requiring the API key.

## 6. Example (synthetic values only)

```sh
curl -sS -X POST "$CAMOFOX_URL/tabs/$TAB/vault-login" \
  -H "Authorization: Bearer $CAMOFOX_API_KEY" -H 'Content-Type: application/json' \
  --data '{"userId":"hermes_test","origin":"https://login.example.com","submit":true,
           "fields":[{"selector":"[data-hermes-vault-slot-0a1b=\"0\"]","value":"dummy@example.com","role":"identifier"},
                     {"selector":"[data-hermes-vault-slot-0a1b=\"1\"]","value":"dummy-password-1","role":"password"}]}'
# → {"ok":true,"url":"https://login.example.com/home"}
```
