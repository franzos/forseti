//! Flow documents in Kratos's wire shape, one builder per kind and state, read by
//! [`crate::flow_json::project`]. Node names, groups, label ids and messages follow the captured
//! Kratos flows in `tests/fixtures/kratos_flows/`.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::backend::identity::FlowKind;

/// A `ui.messages` entry, or a message on one node.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct Message {
    pub(super) id: u64,
    /// `info`, `error` or `success`.
    #[serde(rename = "type")]
    pub(super) kind: String,
    pub(super) text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) context: Option<Value>,
}

impl Message {
    pub(super) fn info(id: u64, text: impl Into<String>) -> Self {
        Self::new(id, "info", text)
    }

    pub(super) fn error(id: u64, text: impl Into<String>) -> Self {
        Self::new(id, "error", text)
    }

    pub(super) fn success(id: u64, text: impl Into<String>) -> Self {
        Self::new(id, "success", text)
    }

    fn new(id: u64, kind: &str, text: impl Into<String>) -> Self {
        Self {
            id,
            kind: kind.to_string(),
            text: text.into(),
            context: None,
        }
    }

    pub(super) fn with_context(mut self, context: Value) -> Self {
        self.context = Some(context);
        self
    }

    fn to_json(&self) -> Value {
        let mut m = json!({ "id": self.id, "text": self.text, "type": self.kind });
        if let Some(ctx) = &self.context {
            m["context"] = ctx.clone();
        }
        m
    }
}

/// A message shown under the input named `node`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(super) struct NodeMessage {
    pub(super) node: String,
    pub(super) message: Message,
}

/// The flow-level fields of a document.
pub(super) struct Meta<'a> {
    pub(super) id: &'a str,
    pub(super) kind: FlowKind,
    pub(super) request_url: &'a str,
    pub(super) return_to: Option<&'a str>,
    pub(super) issued_at: &'a str,
    pub(super) expires_at: &'a str,
    /// Value of the `csrf_token` node: the browser's Forseti CSRF token.
    pub(super) csrf_token: &'a str,
    /// Login only.
    pub(super) requested_aal: Option<&'a str>,
    /// Login only.
    pub(super) refresh: bool,
}

/// Messages stored on the flow by earlier submits, shown after the state's own.
#[derive(Clone, Copy, Default)]
pub(super) struct Notes<'a> {
    pub(super) flow: &'a [Message],
    pub(super) nodes: &'a [NodeMessage],
}

#[derive(Clone, Copy, Default)]
pub(super) struct Traits<'a> {
    pub(super) email: &'a str,
    pub(super) first: &'a str,
    pub(super) last: &'a str,
}

pub(super) enum Screen<'a> {
    Login(Login<'a>),
    Registration(Registration<'a>),
    Verification(Code<'a>),
    Recovery(Code<'a>),
    Settings(Settings<'a>),
}

pub(super) enum Login<'a> {
    /// Sign-in with identifier and password; `identifier` echoes a failed attempt. `providers` are
    /// the configured upstream providers, `passkey` the options of a discoverable sign-in, `code`
    /// adds the submit that mails a sign-in code to the identifier.
    Password {
        identifier: &'a str,
        providers: &'a [&'a str],
        passkey: Option<&'a str>,
        code: bool,
    },
    /// A sign-in code was requested for `identifier`, which rides along hidden for a resend.
    Code { identifier: &'a str },
    /// Re-authentication of the signed-in identity; `providers` are the configured `oidc` ones it
    /// is linked to, `passkey` the options for one of its passkeys, `password` shows the password
    /// inputs.
    Refresh {
        identifier: &'a str,
        providers: &'a [&'a str],
        passkey: Option<&'a str>,
        password: bool,
    },
    /// Second factor; `lookup` only alongside TOTP or a security key, `key` the options for one of
    /// the identity's security keys, `code` the verified address a code can be mailed to. With
    /// none of them only the CSRF token and message 1010004 remain.
    SecondFactor {
        totp: bool,
        lookup: bool,
        key: Option<&'a str>,
        code: Option<&'a str>,
    },
}

pub(super) enum Registration<'a> {
    /// Step 1: the traits, echoed after a failed attempt.
    Profile {
        traits: Traits<'a>,
        providers: &'a [&'a str],
    },
    /// Step 2: the traits ride along hidden while a password or, with `passkey` options, a
    /// passkey is chosen.
    Password {
        traits: Traits<'a>,
        providers: &'a [&'a str],
        passkey: Option<&'a str>,
    },
    /// A provider sign-up without a verified address: the address to use and the provider
    /// whose submit continues the sign-up.
    EmailNeeded { email: &'a str, provider: &'a str },
}

pub(super) enum Code<'a> {
    ChooseMethod,
    /// `code` prefills the code input.
    SentEmail {
        email: &'a str,
        code: &'a str,
    },
    /// Verification links to `continue_to`; recovery keeps the code form.
    PassedChallenge {
        email: &'a str,
        continue_to: &'a str,
    },
}

pub(super) struct Settings<'a> {
    pub(super) traits: Traits<'a>,
    pub(super) totp: Totp<'a>,
    pub(super) lookup: Lookup<'a>,
    /// The last submit was saved: state `success`, message 1050001.
    pub(super) saved: bool,
    /// Settings flow handed over by a completed recovery.
    pub(super) handoff: Option<Handoff>,
    /// A password change asks for the current password.
    pub(super) current_password: bool,
    /// Configured upstream providers, each with whether the identity is linked to it.
    pub(super) providers: &'a [(&'a str, bool)],
    /// A password or a passkey: then any link may be removed; without, all but the last.
    pub(super) other_sign_in: bool,
    /// Passkeys and security keys; `None` without a relying party.
    pub(super) keys: Option<Keys<'a>>,
}

pub(super) struct Keys<'a> {
    /// Security-key registration options, `{"publicKey":{…}}`.
    pub(super) key_options: &'a str,
    /// Passkey registration options, `{"publicKey":{…}}`.
    pub(super) passkey_options: &'a str,
    pub(super) enrolled: &'a [Enrolled<'a>],
    /// Removing a passkey leaves a way to sign in.
    pub(super) passkey_removable: bool,
}

/// A stored key, offered for removal.
pub(super) struct Enrolled<'a> {
    /// Row id, the value of the remove submit.
    pub(super) id: &'a str,
    pub(super) name: &'a str,
    pub(super) added_at: chrono::DateTime<chrono::Utc>,
    pub(super) passkey: bool,
}

pub(super) enum Totp<'a> {
    /// Not enrolled: the enrolment QR (a data URI) and the base32 secret.
    Pending {
        qr: &'a str,
        secret: &'a str,
    },
    Enrolled,
}

/// Lookup states. Stored codes are MACs and are shown only at generation, so unlike Kratos there
/// is no reveal and no revealed state.
pub(super) enum Lookup<'a> {
    /// No TOTP and no security key, so no lookup group at all.
    Unavailable,
    /// A second factor enrolled, no codes yet.
    Offer,
    /// Fresh codes waiting for confirmation.
    Generated(&'a [String]),
    /// Codes stored: regenerate or disable.
    Confirmed,
}

pub(super) struct Handoff {
    /// End of the privileged window.
    pub(super) until: chrono::DateTime<chrono::Utc>,
    pub(super) window_minutes: u32,
}

impl Screen<'_> {
    /// Kratos's `state` for this screen.
    pub(super) fn state(&self) -> &'static str {
        match self {
            Screen::Login(Login::Code { .. }) => "sent_email",
            Screen::Login(_) | Screen::Registration(_) => "choose_method",
            Screen::Verification(code) | Screen::Recovery(code) => match code {
                Code::ChooseMethod => "choose_method",
                Code::SentEmail { .. } => "sent_email",
                Code::PassedChallenge { .. } => "passed_challenge",
            },
            Screen::Settings(s) if s.saved => "success",
            Screen::Settings(_) => "show_form",
        }
    }
}

/// The Kratos-shaped flow document for `screen`.
pub(super) fn document(meta: &Meta<'_>, screen: &Screen<'_>, notes: Notes<'_>) -> Value {
    let mut nodes = Vec::new();
    let mut messages = Vec::new();
    let mut action = format!(
        "/self-service/{}?flow={}",
        meta.kind.path_segment(),
        meta.id
    );
    let csrf = input("default", "csrf_token", "hidden")
        .value(meta.csrf_token)
        .required();
    match screen {
        Screen::Login(login) => login_nodes(login, csrf, &mut nodes, &mut messages),
        Screen::Registration(reg) => registration_nodes(reg, csrf, &mut nodes, &mut messages),
        Screen::Verification(code) => {
            if let Code::PassedChallenge { continue_to, .. } = code {
                action = (*continue_to).to_string();
            }
            verification_nodes(code, csrf, &mut nodes, &mut messages);
        }
        Screen::Recovery(code) => {
            nodes.push(csrf);
            recovery_nodes(code, &mut nodes, &mut messages);
        }
        Screen::Settings(settings) => {
            nodes.push(csrf);
            settings_nodes(settings, &mut nodes, &mut messages);
        }
    }
    messages.extend(notes.flow.iter().map(Message::to_json));

    let mut nodes: Vec<Value> = nodes.into_iter().map(Node::into_json).collect();
    for note in notes.nodes {
        let shown = nodes.iter_mut().find(|n| {
            n.pointer("/attributes/name").and_then(Value::as_str) == Some(&note.node)
                && n.pointer("/attributes/type").and_then(Value::as_str) != Some("hidden")
        });
        match shown.and_then(|n| n.get_mut("messages").and_then(Value::as_array_mut)) {
            Some(list) => list.push(note.message.to_json()),
            // A hook can name a node this screen does not show.
            None => messages.push(note.message.to_json()),
        }
    }

    let is_login = matches!(meta.kind, FlowKind::Login);
    json!({
        "id": meta.id,
        "type": "browser",
        "state": screen.state(),
        "request_url": meta.request_url,
        "return_to": meta.return_to,
        "requested_aal": if is_login { json!(meta.requested_aal.unwrap_or("aal1")) } else { Value::Null },
        "refresh": if is_login { json!(meta.refresh) } else { Value::Null },
        "issued_at": meta.issued_at,
        "expires_at": meta.expires_at,
        "ui": {
            "action": action,
            "method": "POST",
            "nodes": nodes,
            "messages": messages,
        },
    })
}

fn login_nodes(login: &Login<'_>, csrf: Node, nodes: &mut Vec<Node>, messages: &mut Vec<Value>) {
    let providers = match login {
        Login::Password { providers, .. } | Login::Refresh { providers, .. } => providers,
        Login::SecondFactor { .. } | Login::Code { .. } => &[][..],
    };
    match login {
        Login::Password { passkey, .. } | Login::Refresh { passkey, .. } => {
            if let Some(options) = passkey {
                passkey_login(options, nodes);
            }
        }
        Login::SecondFactor { key, .. } => {
            if let Some(options) = key {
                key_login(options, nodes);
            }
        }
        Login::Code { .. } => {}
    }
    nodes.extend(providers.iter().map(|id| sign_in(id)));
    nodes.push(csrf);
    match login {
        Login::Password {
            identifier, code, ..
        } => {
            nodes.push(
                input("default", "identifier", "text")
                    .value(identifier)
                    .required()
                    .attr("autocomplete", "username")
                    .label(email_label()),
            );
            nodes.push(password("current-password"));
            nodes.push(method("password", 1_010_022, "Sign in with password"));
            if *code {
                nodes.push(method("code", 1_010_015, "Send sign in code"));
            }
        }
        Login::Code { identifier } => {
            messages.push(
                Message::info(
                    1_010_014,
                    "A code was sent to the address you provided. If you didn't receive it, please check the spelling of the address and try again.",
                )
                .to_json(),
            );
            nodes.push(input("default", "identifier", "hidden").value(identifier));
            nodes.push(input("code", "method", "hidden").value("code"));
            nodes.push(
                input("code", "code", "text")
                    .required()
                    .attr("maxlength", 12)
                    .label(label(1_070_013, "Login code")),
            );
            nodes.push(method("code", 1_070_009, "Continue"));
            nodes.push(
                input("code", "resend", "submit")
                    .value("code")
                    .label(label(1_070_008, "Resend code")),
            );
        }
        Login::Refresh {
            identifier,
            password: with_password,
            ..
        } => {
            messages.push(
                Message::info(
                    1_010_003,
                    "Please confirm this action by verifying that it is you.",
                )
                .to_json(),
            );
            nodes.push(input("default", "identifier", "hidden").value(identifier));
            if *with_password {
                nodes.push(password("current-password"));
                nodes.push(method("password", 1_010_001, "Sign in"));
            }
        }
        Login::SecondFactor {
            totp, lookup, code, ..
        } => {
            messages.push(
                Message::info(
                    1_010_004,
                    "Please complete the second authentication challenge.",
                )
                .to_json(),
            );
            if *totp {
                nodes.push(
                    input("totp", "totp_code", "text")
                        .required()
                        .label(label(1_010_006, "Authentication code")),
                );
                nodes.push(method("totp", 1_010_009, "Use Authenticator"));
            }
            if *lookup {
                nodes.push(
                    input("lookup_secret", "lookup_secret", "text")
                        .required()
                        .label(label(1_010_007, "Backup recovery code")),
                );
                nodes.push(method(
                    "lookup_secret",
                    1_010_010,
                    "Use backup recovery code",
                ));
            }
            if let Some(address) = code {
                let context = json!({ "address": address, "channel": "email" });
                nodes.push(
                    input("code", "address", "submit")
                        .value(address)
                        .label(json!({
                            "id": 1_010_023,
                            "text": format!("Send code to {address}"),
                            "type": "info",
                            "context": context,
                        })),
                );
            }
        }
    }
}

fn registration_nodes(
    reg: &Registration<'_>,
    csrf: Node,
    nodes: &mut Vec<Node>,
    messages: &mut Vec<Value>,
) {
    match reg {
        Registration::Profile { providers, .. } | Registration::Password { providers, .. } => {
            nodes.extend(providers.iter().map(|id| sign_up(id)));
        }
        Registration::EmailNeeded { provider, .. } => nodes.push(sign_up(provider)),
    }
    nodes.push(csrf);
    match reg {
        Registration::Profile { traits, .. } => {
            trait_nodes("default", traits, false, nodes);
            nodes.push(method("profile", 1_040_001, "Sign up"));
        }
        Registration::EmailNeeded { email, .. } => nodes.push(
            input("default", "traits.email", "email")
                .value(email)
                .required()
                .attr("autocomplete", "email")
                .label(email_label()),
        ),
        Registration::Password {
            traits, passkey, ..
        } => {
            if let Some(options) = passkey {
                passkey_signup(options, nodes);
            }
            messages.push(
                Message::info(
                    1_040_009,
                    "Please choose a credential to authenticate yourself with.",
                )
                .to_json(),
            );
            trait_nodes("default", traits, true, nodes);
            nodes.push(password("new-password"));
            nodes.push(method("password", 1_040_001, "Sign up"));
            nodes.push(
                input("profile", "screen", "submit")
                    .value("previous")
                    .label(label(1_040_008, "Back")),
            );
        }
    }
}

fn verification_nodes(
    code: &Code<'_>,
    csrf: Node,
    nodes: &mut Vec<Node>,
    messages: &mut Vec<Value>,
) {
    match code {
        Code::ChooseMethod => {
            nodes.push(email_input());
            nodes.push(method("code", 1_070_009, "Continue"));
            nodes.push(csrf);
        }
        Code::SentEmail { email, code } => {
            messages.push(
                Message::info(
                    1_080_003,
                    "An email containing a verification code has been sent to the email address you provided. If you have not received an email, check the spelling of the address and make sure to use the address you registered with.",
                )
                .to_json(),
            );
            nodes.push(input("code", "method", "hidden").value("code"));
            nodes.push(
                input("code", "code", "text")
                    .value(code)
                    .required()
                    .attr("maxlength", 12)
                    .label(label(1_070_011, "Verification code")),
            );
            nodes.push(method("code", 1_070_009, "Continue"));
            nodes.push(csrf);
            nodes.push(resend(email));
        }
        Code::PassedChallenge { continue_to, .. } => {
            messages.push(
                Message::success(1_080_002, "You successfully verified your email address.")
                    .to_json(),
            );
            nodes.push(csrf);
            nodes.push(Node::Raw(json!({
                "type": "a",
                "group": "code",
                "attributes": {
                    "href": continue_to,
                    "title": { "id": 1_070_009, "text": "Continue", "type": "info" },
                    "id": "continue",
                    "node_type": "a",
                },
                "messages": [],
                "meta": { "label": label(1_070_009, "Continue") },
            })));
        }
    }
}

fn recovery_nodes(code: &Code<'_>, nodes: &mut Vec<Node>, messages: &mut Vec<Value>) {
    match code {
        Code::ChooseMethod => {
            nodes.push(email_input());
            nodes.push(method("code", 1_070_009, "Continue"));
        }
        Code::SentEmail { email, code } => {
            messages.push(
                Message::info(
                    1_060_003,
                    "An email containing a recovery code has been sent to the email address you provided. If you have not received an email, check the spelling of the address and make sure to use the address you registered with.",
                )
                .to_json(),
            );
            recovery_code_form(email, code, nodes);
        }
        Code::PassedChallenge { email, .. } => recovery_code_form(email, "", nodes),
    }
}

fn recovery_code_form(email: &str, code: &str, nodes: &mut Vec<Node>) {
    nodes.push(
        input("code", "code", "text")
            .value(code)
            .required()
            .attr("maxlength", 12)
            .label(label(1_070_010, "Recovery code")),
    );
    nodes.push(input("code", "method", "hidden").value("code"));
    nodes.push(method("code", 1_070_009, "Continue"));
    nodes.push(resend(email));
}

fn settings_nodes(settings: &Settings<'_>, nodes: &mut Vec<Node>, messages: &mut Vec<Value>) {
    if let Some(handoff) = &settings.handoff {
        let until = crate::db::rfc3339(handoff.until);
        messages.push(
            Message::success(
                1_060_001,
                format!(
                    "You successfully recovered your account. Please change your password or set up an alternative login method (e.g. social sign in) within the next {}.00 minutes.",
                    handoff.window_minutes
                ),
            )
            .with_context(json!({
                "privilegedSessionExpiresAt": until,
                "privileged_session_expires_at": until,
                "privileged_session_expires_at_unix": handoff.until.timestamp(),
            }))
            .to_json(),
        );
    }
    if settings.saved {
        messages.push(Message::success(1_050_001, "Your changes have been saved!").to_json());
    }

    trait_nodes("profile", &settings.traits, false, nodes);
    nodes.push(method("profile", 1_070_003, "Save"));
    if settings.current_password {
        nodes.push(
            input("password", "current_password", "password")
                .required()
                .attr("autocomplete", "current-password")
                .label(label(9_000_004, "Current password")),
        );
    }
    nodes.push(password("new-password"));
    nodes.push(method("password", 1_070_003, "Save"));
    for &(id, linked) in settings.providers {
        let another_link = || settings.providers.iter().any(|&(o, l)| l && o != id);
        if !linked {
            let text = format!("Link {}", display(id));
            nodes.push(provider_submit("link", id, 1_050_002, &text, false));
        } else if settings.other_sign_in || another_link() {
            let text = format!("Unlink {}", display(id));
            nodes.push(provider_submit("unlink", id, 1_050_003, &text, false));
        }
    }

    match settings.totp {
        Totp::Pending { qr, secret } => {
            nodes.push(Node::Raw(json!({
                "type": "img",
                "group": "totp",
                "attributes": {
                    "src": qr,
                    "id": "totp_qr",
                    "width": 256,
                    "height": 256,
                    "node_type": "img",
                },
                "messages": [],
                "meta": { "label": label(1_050_005, "Authenticator app QR code") },
            })));
            nodes.push(Node::Raw(json!({
                "type": "text",
                "group": "totp",
                "attributes": {
                    "text": {
                        "id": 1_050_006,
                        "text": secret,
                        "type": "info",
                        "context": { "secret": secret },
                    },
                    "id": "totp_secret_key",
                    "node_type": "text",
                },
                "messages": [],
                "meta": {
                    "label": label(
                        1_050_017,
                        "This is your authenticator app secret. Use it if you can not scan the QR code.",
                    ),
                },
            })));
            nodes.push(
                input("totp", "totp_code", "text")
                    .required()
                    .label(label(1_070_006, "Verify code")),
            );
            nodes.push(method("totp", 1_070_003, "Save"));
        }
        Totp::Enrolled => nodes.push(
            input("totp", "totp_unlink", "submit")
                .value("true")
                .required()
                .label(label(1_050_004, "Unlink TOTP Authenticator App")),
        ),
    }

    let regenerate = || {
        lookup_submit(
            "lookup_secret_regenerate",
            1_050_008,
            "Generate new backup recovery codes",
        )
    };
    let disable = || lookup_submit("lookup_secret_disable", 1_050_016, "Disable this method");
    match settings.lookup {
        Lookup::Unavailable => {}
        Lookup::Offer => nodes.push(regenerate()),
        Lookup::Generated(codes) => {
            nodes.push(lookup_codes(codes));
            nodes.push(lookup_submit(
                "lookup_secret_confirm",
                1_050_011,
                "Confirm backup recovery codes",
            ));
        }
        Lookup::Confirmed => {
            nodes.push(regenerate());
            nodes.push(disable());
        }
    }

    if let Some(keys) = &settings.keys {
        settings_key_nodes(keys, nodes);
    }
}

/// The script that runs the ceremonies the trigger buttons name.
fn webauthn_script() -> Node {
    Node::Raw(json!({
        "type": "script",
        "group": "webauthn",
        "attributes": {
            "src": "/static/webauthn.js",
            "async": true,
            "type": "text/javascript",
            "id": "webauthn_script",
            "node_type": "script",
        },
        "messages": [],
        "meta": {},
    }))
}

/// A `button` calling `window.<trigger>()`; `value` is empty or the ceremony options.
fn trigger(group: &str, name: &str, trigger: &str, value: &str, label: Value) -> Node {
    input(group, name, "button")
        .value(value)
        .attr("onclick", format!("window.{trigger}()"))
        .attr("onclickTrigger", trigger)
        .label(label)
}

fn passkey_login(options: &str, nodes: &mut Vec<Node>) {
    nodes.push(webauthn_script());
    nodes.push(trigger(
        "passkey",
        "passkey_login_trigger",
        "oryPasskeyLogin",
        "",
        label(1_010_021, "Sign in with passkey"),
    ));
    nodes.push(input("passkey", "passkey_login", "hidden"));
    nodes.push(input("passkey", "passkey_challenge", "hidden").value(options));
}

fn key_login(options: &str, nodes: &mut Vec<Node>) {
    nodes.push(webauthn_script());
    nodes.push(trigger(
        "webauthn",
        "webauthn_login_trigger",
        "oryWebAuthnLogin",
        options,
        label(1_010_008, "Sign in with hardware key"),
    ));
    nodes.push(input("webauthn", "webauthn_login", "hidden"));
}

fn passkey_signup(options: &str, nodes: &mut Vec<Node>) {
    nodes.push(webauthn_script());
    nodes.push(trigger(
        "passkey",
        "passkey_register_trigger",
        "oryPasskeyRegistration",
        "",
        label(1_040_007, "Sign up with passkey"),
    ));
    nodes.push(input("passkey", "passkey_register", "hidden"));
    nodes.push(input("passkey", "passkey_create_data", "hidden").value(options));
}

fn settings_key_nodes(keys: &Keys<'_>, nodes: &mut Vec<Node>) {
    let remove = |key: &Enrolled<'_>| {
        let (group, label_id, noun) = if key.passkey {
            ("passkey", 1_050_020, "passkey")
        } else {
            ("webauthn", 1_050_018, "security key")
        };
        let added_at = crate::db::rfc3339(key.added_at);
        input(group, &format!("{group}_remove"), "submit")
            .value(key.id)
            .label(json!({
                "id": label_id,
                "text": format!("Remove {noun} \"{}\"", key.name),
                "type": "info",
                "context": {
                    "display_name": key.name,
                    "added_at": added_at,
                    "added_at_unix": key.added_at.timestamp(),
                },
            }))
    };
    let security_keys = keys.enrolled.iter().filter(|k| !k.passkey);
    let passkeys = keys.enrolled.iter().filter(|k| k.passkey);

    nodes.extend(security_keys.map(remove));
    nodes.push(
        input("webauthn", "webauthn_register_displayname", "text")
            .label(label(1_050_013, "Name of the security key")),
    );
    nodes.push(input("webauthn", "webauthn_register", "hidden"));
    nodes.push(trigger(
        "webauthn",
        "webauthn_register_trigger",
        "oryWebAuthnRegistration",
        keys.key_options,
        label(1_050_012, "Add security key"),
    ));
    nodes.push(webauthn_script());

    if keys.passkey_removable {
        nodes.extend(passkeys.map(remove));
    }
    nodes.push(trigger(
        "passkey",
        "passkey_register_trigger",
        "oryPasskeySettingsRegistration",
        "",
        label(1_050_019, "Add passkey"),
    ));
    nodes.push(input("passkey", "passkey_settings_register", "hidden"));
    nodes.push(input("passkey", "passkey_create_data", "hidden").value(keys.passkey_options));
}

fn lookup_codes(codes: &[String]) -> Node {
    let secrets: Vec<Value> = codes
        .iter()
        .map(|c| json!({ "id": 1_050_009, "text": c, "type": "info", "context": { "secret": c } }))
        .collect();
    Node::Raw(json!({
        "type": "text",
        "group": "lookup_secret",
        "attributes": {
            "text": {
                "id": 1_050_015,
                "text": codes.join(", "),
                "type": "info",
                "context": { "secrets": secrets },
            },
            "id": "lookup_secret_codes",
            "node_type": "text",
        },
        "messages": [],
        "meta": {
            "label": label(
                1_050_010,
                "These are your back up recovery codes. Please keep them in a safe place!",
            ),
        },
    }))
}

fn lookup_submit(name: &str, label_id: u64, text: &str) -> Node {
    input("lookup_secret", name, "submit")
        .value("true")
        .label(label(label_id, text))
}

/// `traits.email`, `traits.name.first` and `traits.name.last` in `group`.
fn trait_nodes(group: &str, traits: &Traits<'_>, hidden: bool, nodes: &mut Vec<Node>) {
    let ty = |visible: &'static str| if hidden { "hidden" } else { visible };
    nodes.push(
        input(group, "traits.email", ty("email"))
            .value(traits.email)
            .required()
            .attr("autocomplete", "email")
            .label(email_label()),
    );
    nodes.push(
        input(group, "traits.name.first", ty("text"))
            .value(traits.first)
            .label(trait_label("traits.name.first", "First Name")),
    );
    nodes.push(
        input(group, "traits.name.last", ty("text"))
            .value(traits.last)
            .label(trait_label("traits.name.last", "Last Name")),
    );
}

fn email_input() -> Node {
    input("code", "email", "email")
        .required()
        .label(label(1_070_007, "Email"))
}

fn resend(email: &str) -> Node {
    input("code", "email", "submit")
        .value(email)
        .label(label(1_070_008, "Resend code"))
}

fn password(autocomplete: &str) -> Node {
    input("password", "password", "password")
        .required()
        .attr("autocomplete", autocomplete)
        .label(label(1_070_001, "Password"))
}

fn display(id: &str) -> String {
    crate::oidc_providers::display_name(id)
}

fn sign_in(id: &str) -> Node {
    let text = format!("Sign in with {}", display(id));
    provider_submit("provider", id, 1_010_002, &text, true)
}

fn sign_up(id: &str) -> Node {
    let text = format!("Sign up with {}", display(id));
    provider_submit("provider", id, 1_040_002, &text, true)
}

/// An `oidc` submit named `name` with the provider id as its value; sign-in and sign-up labels
/// also carry `provider_id` in their context.
fn provider_submit(name: &str, id: &str, label_id: u64, text: &str, with_id: bool) -> Node {
    let mut context = json!({ "provider": display(id) });
    if with_id {
        context["provider_id"] = json!(id);
    }
    input("oidc", name, "submit")
        .value(id)
        .label(json!({ "id": label_id, "text": text, "type": "info", "context": context }))
}

/// The `method=<group>` submit Kratos names after its group.
fn method(group: &str, label_id: u64, text: &str) -> Node {
    input(group, "method", "submit")
        .value(group)
        .label(label(label_id, text))
}

fn label(id: u64, text: &str) -> Value {
    json!({ "id": id, "text": text, "type": "info" })
}

fn trait_label(name: &str, title: &str) -> Value {
    json!({ "id": 1_070_002, "text": title, "type": "info", "context": { "name": name, "title": title } })
}

fn email_label() -> Value {
    trait_label("traits.email", "E-Mail")
}

enum Node {
    Input {
        group: String,
        attributes: Map<String, Value>,
        label: Option<Value>,
    },
    Raw(Value),
}

fn input(group: &str, name: &str, ty: &str) -> Node {
    let mut attributes = Map::new();
    attributes.insert("name".into(), json!(name));
    attributes.insert("type".into(), json!(ty));
    attributes.insert("disabled".into(), json!(false));
    attributes.insert("node_type".into(), json!("input"));
    Node::Input {
        group: group.to_string(),
        attributes,
        label: None,
    }
}

impl Node {
    fn attr(mut self, key: &str, value: impl Into<Value>) -> Self {
        if let Node::Input { attributes, .. } = &mut self {
            attributes.insert(key.to_string(), value.into());
        }
        self
    }

    /// Kratos leaves `value` out when there is none.
    fn value(self, value: &str) -> Self {
        if value.is_empty() {
            self
        } else {
            self.attr("value", value)
        }
    }

    fn required(self) -> Self {
        self.attr("required", true)
    }

    fn label(mut self, value: Value) -> Self {
        if let Node::Input { label, .. } = &mut self {
            *label = Some(value);
        }
        self
    }

    fn into_json(self) -> Value {
        match self {
            Node::Input {
                group,
                attributes,
                label,
            } => json!({
                "type": "input",
                "group": group,
                "attributes": attributes,
                "messages": [],
                "meta": label.map_or_else(|| json!({}), |l| json!({ "label": l })),
            }),
            Node::Raw(v) => v,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::flow_json::project;
    use crate::settings::two_factor::{PageFlags, page_flags};

    /// (group, node type, name or id, input type, label id, required)
    type Tuple = (String, String, String, String, u64, bool);

    /// Placeholder ceremony options; the comparison does not read values.
    const OPTIONS: &str = r#"{"publicKey":{}}"#;

    /// The upstream provider configured on the stack the fixtures were captured from.
    const PROVIDERS: &[&str] = &["playground"];

    fn tuples(doc: &Value, without_lookup: bool) -> BTreeSet<Tuple> {
        doc.pointer("/ui/nodes")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|n| {
                let s = |ptr: &str| {
                    n.pointer(ptr)
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string()
                };
                let group = s("/group");
                let key = if n.pointer("/attributes/id").is_some() {
                    s("/attributes/id")
                } else {
                    s("/attributes/name")
                };
                // The projector drops this node; language is set at /settings/language.
                let skip = key == "traits.preferred_language"
                    || (without_lookup && group == "lookup_secret");
                (!skip).then(|| {
                    (
                        group,
                        s("/type"),
                        key,
                        s("/attributes/type"),
                        n.pointer("/meta/label/id")
                            .and_then(Value::as_u64)
                            .unwrap_or(0),
                        n.pointer("/attributes/required").and_then(Value::as_bool) == Some(true),
                    )
                })
            })
            .collect()
    }

    /// Attributes and label of each `oidc` node, in document order.
    fn oidc_nodes(doc: &Value) -> Vec<(Value, Value)> {
        doc.pointer("/ui/nodes")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter(|n| n["group"] == "oidc")
            .map(|n| (n["attributes"].clone(), n["meta"]["label"].clone()))
            .collect()
    }

    fn oidc_names(doc: &Value) -> Vec<(String, String)> {
        oidc_nodes(doc)
            .into_iter()
            .map(|(a, _)| {
                let s = |k: &str| a[k].as_str().unwrap_or_default().to_string();
                (s("name"), s("value"))
            })
            .collect()
    }

    fn message_ids(doc: &Value) -> Vec<u64> {
        doc.pointer("/ui/messages")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .map(|m| m["id"].as_u64().unwrap())
            .collect()
    }

    fn node_message_ids(doc: &Value) -> BTreeSet<(String, u64)> {
        let mut out = BTreeSet::new();
        for n in doc.pointer("/ui/nodes").and_then(Value::as_array).unwrap() {
            for m in n["messages"].as_array().unwrap() {
                let name = n
                    .pointer("/attributes/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                out.insert((name.to_string(), m["id"].as_u64().unwrap()));
            }
        }
        out
    }

    fn fixture(file: &str) -> Value {
        let path = format!(
            "{}/tests/fixtures/kratos_flows/{file}.json",
            env!("CARGO_MANIFEST_DIR")
        );
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
    }

    fn codes() -> Vec<String> {
        (0..10).map(|i| format!("abc{i}-defg-hijk")).collect()
    }

    const TRAITS: Traits<'static> = Traits {
        email: "ann@example.com",
        first: "Ann",
        last: "Lee",
    };

    struct Case {
        file: &'static str,
        kind: FlowKind,
        requested_aal: Option<&'static str>,
        refresh: bool,
        request_url: &'static str,
        notes: Notes<'static>,
    }

    fn case(file: &'static str, kind: FlowKind) -> Case {
        Case {
            file,
            kind,
            requested_aal: None,
            refresh: false,
            request_url: "http://localhost:3000/self-service/x/browser",
            notes: Notes::default(),
        }
    }

    fn native(case: &Case, screen: &Screen<'_>) -> Value {
        let meta = Meta {
            id: "flow-1",
            kind: case.kind,
            request_url: case.request_url,
            return_to: None,
            issued_at: "2026-11-13T17:26:21.000000+00:00",
            expires_at: "2026-11-13T17:36:21.000000+00:00",
            csrf_token: "csrf-token",
            requested_aal: case.requested_aal,
            refresh: case.refresh,
        };
        document(&meta, screen, case.notes)
    }

    static INVALID_CREDENTIALS: std::sync::LazyLock<Vec<Message>> =
        std::sync::LazyLock::new(|| {
            vec![Message::error(
                4_000_006,
                "The provided credentials are invalid.",
            )]
        });
    static INVALID_TOTP: std::sync::LazyLock<Vec<NodeMessage>> = std::sync::LazyLock::new(|| {
        vec![NodeMessage {
            node: "totp_code".into(),
            message: Message::error(4_000_008, "The provided authentication code is invalid."),
        }]
    });

    fn keys() -> Keys<'static> {
        Keys {
            key_options: OPTIONS,
            passkey_options: OPTIONS,
            enrolled: &[],
            passkey_removable: true,
        }
    }

    fn handoff() -> Handoff {
        Handoff {
            until: chrono::DateTime::parse_from_rfc3339("2026-11-13T17:41:21Z")
                .unwrap()
                .with_timezone(&chrono::Utc),
            window_minutes: 15,
        }
    }

    /// Every fixture with the native screen for the same state. The pending TOTP enrolment and
    /// lookup codes are placeholders; the QR is not decoded.
    fn pairs(codes: &[String]) -> Vec<(Case, Screen<'_>)> {
        let pending = || Totp::Pending {
            qr: "data:image/svg+xml;base64,AA==",
            secret: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        };
        let settings = |totp, lookup, saved, handoff| {
            Screen::Settings(super::Settings {
                traits: TRAITS,
                totp,
                lookup,
                saved,
                handoff,
                current_password: false,
                providers: &[("playground", false)],
                other_sign_in: true,
                keys: Some(keys()),
            })
        };
        let aal2 = |file| Case {
            requested_aal: Some("aal2"),
            ..case(file, FlowKind::Login)
        };
        let refresh = |file| Case {
            requested_aal: Some("aal1"),
            refresh: true,
            ..case(file, FlowKind::Login)
        };
        vec![
            (
                case("login", FlowKind::Login),
                Screen::Login(Login::Password {
                    identifier: "",
                    providers: PROVIDERS,
                    passkey: Some(OPTIONS),
                    code: false,
                }),
            ),
            (
                Case {
                    notes: Notes {
                        flow: &INVALID_CREDENTIALS,
                        nodes: &[],
                    },
                    ..case("login_invalid_credentials", FlowKind::Login)
                },
                Screen::Login(Login::Password {
                    identifier: "ann@example.com",
                    providers: PROVIDERS,
                    passkey: Some(OPTIONS),
                    code: false,
                }),
            ),
            (
                aal2("login_aal2_no_second_factor"),
                Screen::Login(Login::SecondFactor {
                    totp: false,
                    lookup: false,
                    key: None,
                    code: None,
                }),
            ),
            (
                aal2("login_aal2_totp"),
                Screen::Login(Login::SecondFactor {
                    totp: true,
                    lookup: false,
                    key: None,
                    code: None,
                }),
            ),
            (
                aal2("login_aal2_totp_lookup"),
                Screen::Login(Login::SecondFactor {
                    totp: true,
                    lookup: true,
                    key: None,
                    code: None,
                }),
            ),
            (
                refresh("login_refresh"),
                Screen::Login(Login::Refresh {
                    identifier: "ann@example.com",
                    providers: &[],
                    passkey: None,
                    password: true,
                }),
            ),
            (
                refresh("login_refresh_aal2"),
                Screen::Login(Login::Refresh {
                    identifier: "ann@example.com",
                    providers: &[],
                    passkey: None,
                    password: true,
                }),
            ),
            (
                case("registration_profile", FlowKind::Registration),
                Screen::Registration(super::Registration::Profile {
                    traits: Traits::default(),
                    providers: PROVIDERS,
                }),
            ),
            (
                case("registration_password", FlowKind::Registration),
                Screen::Registration(super::Registration::Password {
                    traits: TRAITS,
                    providers: PROVIDERS,
                    passkey: Some(OPTIONS),
                }),
            ),
            (
                case("verification_choose_method", FlowKind::Verification),
                Screen::Verification(Code::ChooseMethod),
            ),
            (
                case("verification_sent_email", FlowKind::Verification),
                Screen::Verification(Code::SentEmail {
                    email: "ann@example.com",
                    code: "",
                }),
            ),
            (
                case("verification_passed_challenge", FlowKind::Verification),
                Screen::Verification(Code::PassedChallenge {
                    email: "ann@example.com",
                    continue_to: "http://localhost:3000/",
                }),
            ),
            (
                case("recovery_choose_method", FlowKind::Recovery),
                Screen::Recovery(Code::ChooseMethod),
            ),
            (
                case("recovery_sent_email", FlowKind::Recovery),
                Screen::Recovery(Code::SentEmail {
                    email: "ann@example.com",
                    code: "",
                }),
            ),
            (
                case("recovery_passed_challenge", FlowKind::Recovery),
                Screen::Recovery(Code::PassedChallenge {
                    email: "ann@example.com",
                    continue_to: "",
                }),
            ),
            (
                case("settings_fresh", FlowKind::Settings),
                settings(pending(), Lookup::Unavailable, false, None),
            ),
            (
                Case {
                    request_url: "http://localhost:3000/self-service/recovery?flow=r&return_to=http%3A%2F%2Flocalhost%3A3000%2F",
                    ..case("settings_recovery_handoff", FlowKind::Settings)
                },
                settings(pending(), Lookup::Unavailable, false, Some(handoff())),
            ),
            (
                Case {
                    notes: Notes {
                        flow: &[],
                        nodes: &INVALID_TOTP,
                    },
                    ..case("settings_totp_pending", FlowKind::Settings)
                },
                settings(pending(), Lookup::Unavailable, false, None),
            ),
            (
                case("settings_totp_enrolled", FlowKind::Settings),
                settings(Totp::Enrolled, Lookup::Offer, false, None),
            ),
            (
                case("settings_totp_enrolled_submit", FlowKind::Settings),
                settings(Totp::Enrolled, Lookup::Offer, true, None),
            ),
            (
                case("settings_lookup_generated", FlowKind::Settings),
                settings(Totp::Enrolled, Lookup::Generated(codes), false, None),
            ),
            (
                case("settings_lookup_confirmed", FlowKind::Settings),
                settings(Totp::Enrolled, Lookup::Confirmed, false, None),
            ),
            (
                case("settings_lookup_confirmed_submit", FlowKind::Settings),
                settings(Totp::Enrolled, Lookup::Confirmed, true, None),
            ),
        ]
    }

    /// Kratos states native does not have: lookup codes are shown only at generation.
    const NO_NATIVE_STATE: &[&str] = &["settings_lookup_revealed"];

    /// The Kratos node tuples a native document must match. Where Kratos offers
    /// `lookup_secret_reveal`, native offers Kratos's `lookup_secret_regenerate` node instead.
    fn expected_tuples(kratos: &Value, without_lookup: bool) -> BTreeSet<Tuple> {
        let mut expected = tuples(kratos, without_lookup);
        let reveal = expected
            .iter()
            .find(|t| t.2 == "lookup_secret_reveal")
            .cloned();
        if let Some(reveal) = reveal {
            expected.remove(&reveal);
            let regenerate = tuples(&fixture("settings_totp_enrolled"), false)
                .into_iter()
                .find(|t| t.2 == "lookup_secret_regenerate")
                .unwrap();
            expected.insert(regenerate);
        }
        expected
    }

    /// Native settings flows omit the lookup group until TOTP is enrolled.
    fn without_lookup(screen: &Screen<'_>) -> bool {
        matches!(
            screen,
            Screen::Settings(super::Settings {
                lookup: Lookup::Unavailable,
                ..
            })
        )
    }

    #[test]
    fn every_fixture_has_a_native_document_with_the_same_nodes_and_messages() {
        let codes = codes();
        let pairs = pairs(&codes);
        let mut files: Vec<&str> = pairs.iter().map(|(c, _)| c.file).collect();
        files.extend(NO_NATIVE_STATE);
        files.sort_unstable();
        let mut on_disk: Vec<String> = std::fs::read_dir(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/kratos_flows"
        ))
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter_map(|n| n.strip_suffix(".json").map(str::to_string))
        .collect();
        on_disk.sort_unstable();
        assert_eq!(files, on_disk, "one native screen per fixture");

        for (case, screen) in &pairs {
            let file = case.file;
            let kratos = fixture(file);
            let ours = native(case, screen);
            assert_eq!(
                tuples(&ours, false),
                expected_tuples(&kratos, without_lookup(screen)),
                "{file}: nodes"
            );
            assert_eq!(oidc_nodes(&ours), oidc_nodes(&kratos), "{file}: oidc nodes");
            assert_eq!(message_ids(&ours), message_ids(&kratos), "{file}: messages");
            assert_eq!(
                node_message_ids(&ours),
                node_message_ids(&kratos),
                "{file}: node messages"
            );
            assert_eq!(ours["state"], kratos["state"], "{file}: state");
            assert_eq!(screen.state(), kratos["state"], "{file}: state()");

            let (ours, kratos) = (project(&ours), project(&kratos));
            assert_eq!(ours.state, kratos.state, "{file}");
            assert_eq!(
                ours.requested_aal, kratos.requested_aal,
                "{file}: requested_aal"
            );
            assert_eq!(ours.refresh, kratos.refresh, "{file}: refresh");
            // Only settings handlers read the flag; Kratos's own recovery flows also set it.
            if matches!(case.kind, FlowKind::Settings) {
                assert_eq!(
                    ours.recovery_handoff, kratos.recovery_handoff,
                    "{file}: handoff"
                );
            }
            assert_eq!(
                ours.totp_qr.is_some(),
                kratos.totp_qr.is_some(),
                "{file}: qr"
            );
            assert_eq!(
                ours.totp_secret.is_some(),
                kratos.totp_secret.is_some(),
                "{file}"
            );
            assert_eq!(ours.csrf_token.as_deref(), Some("csrf-token"), "{file}");
            // Native lookup codes: 10 of `xxxx-xxxx-xxxx`; Kratos shows 12 of 8 characters.
            assert_eq!(
                ours.lookup_codes.len(),
                kratos.lookup_codes.len() * 10 / 12,
                "{file}"
            );
            if file != "verification_passed_challenge" {
                let action = format!("/self-service/{}?flow=flow-1", case.kind.path_segment());
                assert_eq!(ours.form_action, action, "{file}");
            }
            for (group, input) in &ours.inputs {
                if input.name == "method" && input.input_type == "submit" {
                    assert_eq!(&input.value, group, "{file}: method value");
                }
            }
        }
    }

    #[test]
    fn verification_success_continues_to_the_return_target() {
        let case = case("verification_passed_challenge", FlowKind::Verification);
        let doc = native(
            &case,
            &Screen::Verification(Code::PassedChallenge {
                email: "ann@example.com",
                continue_to: "http://localhost:3000/oauth/login?login_challenge=c",
            }),
        );
        assert_eq!(
            doc.pointer("/ui/action").and_then(Value::as_str),
            Some("http://localhost:3000/oauth/login?login_challenge=c")
        );
        assert!(project(&doc).has_node("code", "continue"));
    }

    #[test]
    fn prefilled_code_and_handoff_context_reach_the_projection() {
        let case = case("verification_sent_email", FlowKind::Verification);
        let flow = project(&native(
            &case,
            &Screen::Verification(Code::SentEmail {
                email: "ann@example.com",
                code: "123456",
            }),
        ));
        let code = flow.inputs("code").find(|i| i.name == "code").unwrap();
        assert_eq!(code.value, "123456");
        let resend = flow
            .inputs("code")
            .find(|i| i.name == "email" && i.input_type == "submit")
            .unwrap();
        assert_eq!(resend.value, "ann@example.com");

        let doc = native(
            &case_with_handoff(),
            &Screen::Settings(super::Settings {
                traits: TRAITS,
                totp: Totp::Enrolled,
                lookup: Lookup::Offer,
                saved: false,
                handoff: Some(handoff()),
                current_password: false,
                providers: &[],
                other_sign_in: true,
                keys: None,
            }),
        );
        let msg = &project(&doc).messages[0];
        assert_eq!(msg.id, 1_060_001);
        assert_eq!(
            msg.context["privileged_session_expires_at_unix"],
            1_794_591_681
        );
        assert!(msg.text.contains("15.00 minutes"), "{}", msg.text);
    }

    fn case_with_handoff() -> Case {
        Case {
            request_url: "http://localhost:3000/self-service/recovery?flow=r",
            ..case("settings_recovery_handoff", FlowKind::Settings)
        }
    }

    #[test]
    fn two_factor_page_contract_per_settings_state() {
        let codes = codes();
        let expected = [
            ("settings_fresh", (false, false, false, false)),
            ("settings_recovery_handoff", (false, false, false, false)),
            ("settings_totp_pending", (false, false, false, false)),
            ("settings_totp_enrolled", (true, false, false, true)),
            ("settings_totp_enrolled_submit", (true, false, false, true)),
            ("settings_lookup_generated", (true, false, true, true)),
            ("settings_lookup_confirmed", (true, true, false, false)),
            (
                "settings_lookup_confirmed_submit",
                (true, true, false, false),
            ),
        ];
        let pairs = pairs(&codes);
        for (file, (totp, lookup, regenerated, needs_codes)) in expected {
            let (case, screen) = pairs.iter().find(|(c, _)| c.file == file).unwrap();
            let ours = page_flags(&project(&native(case, screen)));
            assert_eq!(
                ours,
                PageFlags {
                    totp_enrolled: totp,
                    lookup_enrolled: lookup,
                    show_lookup_codes: regenerated,
                    needs_recovery_codes: needs_codes,
                },
                "{file}"
            );
            assert_eq!(ours, page_flags(&project(&fixture(file))), "{file}: Kratos");
        }
    }

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.to_string(), value.to_string())
    }

    #[test]
    fn refresh_offers_linked_providers_and_the_second_factor_none() {
        let refresh = Case {
            requested_aal: Some("aal1"),
            refresh: true,
            ..case("login_refresh", FlowKind::Login)
        };
        let doc = native(
            &refresh,
            &Screen::Login(Login::Refresh {
                identifier: "ann@example.com",
                providers: &["github"],
                passkey: None,
                password: true,
            }),
        );
        assert_eq!(oidc_names(&doc), [pair("provider", "github")]);
        assert_eq!(oidc_nodes(&doc)[0].1["id"], 1_010_002);
        assert_eq!(oidc_nodes(&doc)[0].1["text"], "Sign in with GitHub");
        assert!(project(&doc).has_node("password", "password"));

        let aal2 = Case {
            requested_aal: Some("aal2"),
            ..case("login_aal2_totp", FlowKind::Login)
        };
        let doc = native(
            &aal2,
            &Screen::Login(Login::SecondFactor {
                totp: true,
                lookup: false,
                key: None,
                code: None,
            }),
        );
        assert!(oidc_nodes(&doc).is_empty());
    }

    #[test]
    fn email_needed_asks_for_the_address_and_continues_with_the_provider() {
        let case = case("registration_profile", FlowKind::Registration);
        let doc = native(
            &case,
            &Screen::Registration(super::Registration::EmailNeeded {
                email: "typed@example.com",
                provider: "playground",
            }),
        );
        assert_eq!(oidc_names(&doc), [pair("provider", "playground")]);
        assert_eq!(oidc_nodes(&doc)[0].1["id"], 1_040_002);
        let flow = project(&doc);
        assert!(flow.inputs("profile").next().is_none());
        assert!(flow.inputs("password").next().is_none());
        let email = flow
            .inputs("default")
            .find(|i| i.name == "traits.email")
            .unwrap();
        assert_eq!(
            (email.input_type.as_str(), email.value.as_str()),
            ("email", "typed@example.com")
        );
        assert_eq!(flow.csrf_token.as_deref(), Some("csrf-token"));
        assert_eq!(flow.state, "choose_method");
    }

    #[test]
    fn settings_unlink_needs_a_password_or_another_link() {
        let settings = |providers, other_sign_in| {
            native(
                &case("settings_fresh", FlowKind::Settings),
                &Screen::Settings(super::Settings {
                    traits: TRAITS,
                    totp: Totp::Enrolled,
                    lookup: Lookup::Offer,
                    saved: false,
                    handoff: None,
                    current_password: false,
                    providers,
                    other_sign_in,
                    keys: None,
                }),
            )
        };
        let one = &[("github", true), ("playground", false)][..];
        assert_eq!(
            oidc_names(&settings(one, true)),
            [pair("unlink", "github"), pair("link", "playground")]
        );
        assert_eq!(
            oidc_names(&settings(one, false)),
            [pair("link", "playground")],
            "the last way in is not offered for removal"
        );
        let two = &[("github", true), ("playground", true)][..];
        let doc = settings(two, false);
        assert_eq!(
            oidc_names(&doc),
            [pair("unlink", "github"), pair("unlink", "playground")]
        );
        assert_eq!(oidc_nodes(&doc)[0].1["id"], 1_050_003);
        assert_eq!(oidc_nodes(&doc)[0].1["text"], "Unlink GitHub");
    }

    fn node<'a>(doc: &'a Value, key: &str) -> Vec<&'a Value> {
        doc.pointer("/ui/nodes")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter(|n| n["attributes"]["id"] == key || n["attributes"]["name"] == key)
            .collect()
    }

    #[test]
    fn the_script_node_points_at_forsetis_own_script() {
        let doc = native(
            &case("login", FlowKind::Login),
            &Screen::Login(Login::Password {
                identifier: "",
                providers: &[],
                passkey: Some(OPTIONS),
                code: false,
            }),
        );
        let scripts = node(&doc, "webauthn_script");
        assert_eq!(scripts.len(), 1);
        assert_eq!(
            *scripts[0],
            json!({
                "type": "script",
                "group": "webauthn",
                "attributes": {
                    "src": "/static/webauthn.js",
                    "async": true,
                    "type": "text/javascript",
                    "id": "webauthn_script",
                    "node_type": "script",
                },
                "messages": [],
                "meta": {},
            })
        );
        let flow = project(&doc);
        assert_eq!(
            flow.webauthn_scripts()
                .iter()
                .map(|s| (s.src.as_str(), s.is_async))
                .collect::<Vec<_>>(),
            [("/static/webauthn.js", true)]
        );
        let trigger = flow
            .inputs("passkey")
            .find(|i| i.name == "passkey_login_trigger")
            .unwrap();
        assert_eq!(trigger.onclick.as_deref(), Some("window.oryPasskeyLogin()"));
        let challenge = flow
            .inputs("passkey")
            .find(|i| i.name == "passkey_challenge")
            .unwrap();
        assert_eq!(challenge.value, OPTIONS);
    }

    #[test]
    fn no_webauthn_node_without_a_ceremony() {
        let screens = [
            Screen::Login(Login::Password {
                identifier: "",
                providers: &[],
                passkey: None,
                code: true,
            }),
            Screen::Login(Login::Code {
                identifier: "ann@example.com",
            }),
            Screen::Login(Login::SecondFactor {
                totp: true,
                lookup: false,
                key: None,
                code: None,
            }),
            Screen::Registration(super::Registration::Password {
                traits: TRAITS,
                providers: &[],
                passkey: None,
            }),
            Screen::Settings(super::Settings {
                traits: TRAITS,
                totp: Totp::Enrolled,
                lookup: Lookup::Offer,
                saved: false,
                handoff: None,
                current_password: false,
                providers: &[],
                other_sign_in: true,
                keys: None,
            }),
        ];
        for screen in &screens {
            let doc = native(&case("login", FlowKind::Login), screen);
            let groups: Vec<_> = doc["ui"]["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|n| n["group"] == "webauthn" || n["group"] == "passkey")
                .collect();
            assert!(groups.is_empty(), "{groups:?}");
        }
    }

    /// Kratos v26.2.0 `selfservice/strategy/code` (`populateChooseMethodFlow`,
    /// `populateEmailSentFlow`, `node.go`); no capture is in the fixtures.
    #[test]
    fn code_sign_in_has_kratoss_node_shape() {
        let tuple = |group: &str, name: &str, ty: &str, label: u64, required: bool| {
            (
                group.to_string(),
                "input".to_string(),
                name.to_string(),
                ty.to_string(),
                label,
                required,
            )
        };
        let login = case("login", FlowKind::Login);
        let offer = |code| {
            native(
                &login,
                &Screen::Login(Login::Password {
                    identifier: "",
                    providers: &[],
                    passkey: None,
                    code,
                }),
            )
        };
        let (with, without) = (offer(true), offer(false));
        let added: Vec<_> = tuples(&with, false)
            .difference(&tuples(&without, false))
            .cloned()
            .collect();
        assert_eq!(added, [tuple("code", "method", "submit", 1_010_015, false)]);
        assert_eq!(with["state"], "choose_method");

        let screen = Screen::Login(Login::Code {
            identifier: "ann@example.com",
        });
        let doc = native(&login, &screen);
        assert_eq!(doc["state"], "sent_email");
        assert_eq!(screen.state(), "sent_email");
        assert_eq!(message_ids(&doc), [1_010_014]);
        assert_eq!(
            tuples(&doc, false),
            BTreeSet::from([
                tuple("default", "csrf_token", "hidden", 0, true),
                tuple("default", "identifier", "hidden", 0, false),
                tuple("code", "method", "hidden", 0, false),
                tuple("code", "code", "text", 1_070_013, true),
                tuple("code", "method", "submit", 1_070_009, false),
                tuple("code", "resend", "submit", 1_070_008, false),
            ])
        );
        let flow = project(&doc);
        assert_eq!(flow.state, "sent_email");
        let code: Vec<_> = flow
            .inputs("code")
            .map(|i| (i.name.as_str(), i.input_type.as_str(), i.value.as_str()))
            .collect();
        assert_eq!(
            code,
            [
                ("method", "hidden", "code"),
                ("code", "text", ""),
                ("method", "submit", "code"),
                ("resend", "submit", "code"),
            ]
        );
        assert_eq!(
            flow.default_hidden()
                .iter()
                .find(|i| i.name == "identifier")
                .map(|i| i.value.as_str()),
            Some("ann@example.com")
        );
    }

    /// Kratos v26.2.0 `populateChooseMethodFlow` at AAL2: one `address` submit per address.
    #[test]
    fn the_second_factor_offers_a_code_to_the_verified_address() {
        let login = case("login", FlowKind::Login);
        let step_up = |code| {
            native(
                &login,
                &Screen::Login(Login::SecondFactor {
                    totp: true,
                    lookup: false,
                    key: None,
                    code,
                }),
            )
        };
        let (with, without) = (step_up(Some("ann@example.com")), step_up(None));
        let added: Vec<_> = tuples(&with, false)
            .difference(&tuples(&without, false))
            .cloned()
            .collect();
        assert_eq!(
            added,
            [(
                "code".to_string(),
                "input".to_string(),
                "address".to_string(),
                "submit".to_string(),
                1_010_023,
                false
            )]
        );
        assert_eq!(message_ids(&with), [1_010_004]);
        let node = with["ui"]["nodes"]
            .as_array()
            .unwrap()
            .iter()
            .find(|n| n["attributes"]["name"] == "address")
            .unwrap();
        assert_eq!(node["attributes"]["value"], "ann@example.com");
        assert_eq!(
            node["meta"]["label"]["context"],
            json!({ "address": "ann@example.com", "channel": "email" })
        );
        assert_eq!(
            node["meta"]["label"]["text"],
            "Send code to ann@example.com"
        );
    }

    #[test]
    fn the_current_password_input_comes_before_the_new_one() {
        let screen = |current_password| {
            Screen::Settings(super::Settings {
                traits: TRAITS,
                totp: Totp::Enrolled,
                lookup: Lookup::Offer,
                saved: false,
                handoff: None,
                current_password,
                providers: &[],
                other_sign_in: true,
                keys: None,
            })
        };
        let names = |doc: &Value| -> Vec<String> {
            doc["ui"]["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|n| n["group"] == "password")
                .map(|n| n["attributes"]["name"].as_str().unwrap().to_string())
                .collect()
        };
        let settings = case("settings_fresh", FlowKind::Settings);
        let doc = native(&settings, &screen(true));
        assert_eq!(names(&doc), ["current_password", "password", "method"]);
        let nodes = doc["ui"]["nodes"].as_array().unwrap();
        let current = nodes
            .iter()
            .find(|n| n["attributes"]["name"] == "current_password")
            .unwrap();
        assert_eq!(current["attributes"]["type"], "password");
        assert_eq!(current["attributes"]["autocomplete"], "current-password");
        assert_eq!(current["attributes"]["required"], true);
        assert_eq!(current["meta"]["label"]["id"], 9_000_004);
        let new = nodes
            .iter()
            .find(|n| n["attributes"]["name"] == "password")
            .unwrap();
        assert_eq!(new["attributes"]["autocomplete"], "new-password");

        let doc = native(&settings, &screen(false));
        assert_eq!(names(&doc), ["password", "method"]);
    }

    #[test]
    fn the_second_factor_offers_a_security_key() {
        let aal2 = Case {
            requested_aal: Some("aal2"),
            ..case("login_aal2_totp", FlowKind::Login)
        };
        let doc = native(
            &aal2,
            &Screen::Login(Login::SecondFactor {
                totp: false,
                lookup: true,
                key: Some(OPTIONS),
                code: None,
            }),
        );
        let trigger = node(&doc, "webauthn_login_trigger");
        assert_eq!(
            *trigger[0],
            json!({
                "type": "input",
                "group": "webauthn",
                "attributes": {
                    "name": "webauthn_login_trigger",
                    "type": "button",
                    "value": OPTIONS,
                    "disabled": false,
                    "onclick": "window.oryWebAuthnLogin()",
                    "onclickTrigger": "oryWebAuthnLogin",
                    "node_type": "input",
                },
                "messages": [],
                "meta": { "label": { "id": 1_010_008, "text": "Sign in with hardware key", "type": "info" } },
            })
        );
        let hidden = node(&doc, "webauthn_login");
        assert_eq!(hidden[0]["group"], "webauthn");
        assert_eq!(hidden[0]["attributes"]["type"], "hidden");
        assert_eq!(node(&doc, "webauthn_script").len(), 1);
        assert!(project(&doc).has_node("lookup_secret", "lookup_secret"));
        assert_eq!(message_ids(&doc), [1_010_004]);
    }

    #[test]
    fn refresh_offers_a_passkey_of_the_identity() {
        let refresh = Case {
            requested_aal: Some("aal1"),
            refresh: true,
            ..case("login_refresh", FlowKind::Login)
        };
        for with_password in [true, false] {
            let doc = native(
                &refresh,
                &Screen::Login(Login::Refresh {
                    identifier: "ann@example.com",
                    providers: &[],
                    passkey: Some(OPTIONS),
                    password: with_password,
                }),
            );
            let flow = project(&doc);
            for name in [
                "passkey_login_trigger",
                "passkey_login",
                "passkey_challenge",
            ] {
                assert!(flow.has_node("passkey", name), "{name}");
            }
            assert!(flow.has_node("webauthn", "webauthn_script"));
            assert_eq!(flow.has_node("password", "password"), with_password);
            assert_eq!(flow.has_node("password", "method"), with_password);
            assert!(flow.has_node("default", "identifier"));
            assert_eq!(message_ids(&doc), [1_010_003]);
        }
    }

    #[test]
    fn settings_offer_each_key_for_removal_with_its_name_and_date() {
        let added_at = chrono::DateTime::parse_from_rfc3339("2026-11-20T08:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let enrolled = [
            Enrolled {
                id: "row-key",
                name: "YubiKey",
                added_at,
                passkey: false,
            },
            Enrolled {
                id: "row-passkey",
                name: "Laptop",
                added_at,
                passkey: true,
            },
        ];
        let settings = |passkey_removable| {
            native(
                &case("settings_fresh", FlowKind::Settings),
                &Screen::Settings(super::Settings {
                    traits: TRAITS,
                    totp: Totp::Enrolled,
                    lookup: Lookup::Offer,
                    saved: false,
                    handoff: None,
                    current_password: false,
                    providers: &[],
                    other_sign_in: true,
                    keys: Some(Keys {
                        enrolled: &enrolled,
                        passkey_removable,
                        ..keys()
                    }),
                }),
            )
        };
        let doc = settings(true);
        let remove = node(&doc, "webauthn_remove");
        assert_eq!(
            *remove[0],
            json!({
                "type": "input",
                "group": "webauthn",
                "attributes": {
                    "name": "webauthn_remove",
                    "type": "submit",
                    "value": "row-key",
                    "disabled": false,
                    "node_type": "input",
                },
                "messages": [],
                "meta": { "label": {
                    "id": 1_050_018,
                    "text": "Remove security key \"YubiKey\"",
                    "type": "info",
                    "context": {
                        "display_name": "YubiKey",
                        "added_at": "2026-11-20T08:00:00.000000+00:00",
                        "added_at_unix": 1_795_161_600,
                    },
                } },
            })
        );
        let remove = node(&doc, "passkey_remove");
        assert_eq!(remove.len(), 1);
        assert_eq!(remove[0]["group"], "passkey");
        assert_eq!(remove[0]["attributes"]["value"], "row-passkey");
        assert_eq!(remove[0]["meta"]["label"]["id"], 1_050_020);
        assert_eq!(
            remove[0]["meta"]["label"]["text"],
            "Remove passkey \"Laptop\""
        );
        assert_eq!(node(&doc, "webauthn_script").len(), 1);
        assert!(page_flags(&project(&doc)).needs_recovery_codes);

        let doc = settings(false);
        assert!(
            node(&doc, "passkey_remove").is_empty(),
            "the last way in is not offered for removal"
        );
        assert_eq!(node(&doc, "webauthn_remove").len(), 1);
    }
}
