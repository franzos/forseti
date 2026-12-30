//! Kratos account-recovery flow handler.

use askama::Template;
use axum::extract::{Query, State};
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};

use crate::backend::IdentityBackend;
use crate::backend::identity::FlowInit;
use crate::backend::identity::FlowKind;
use crate::backend::identity::FlowOutcome;
use crate::cookies;
use crate::flow_view::*;
use crate::page_chrome::{Chrome, PageChrome};
use crate::render::render;
use crate::state::AppState;
use crate::{FlowQuery, render_error_boundary};

#[derive(Template)]
#[template(path = "recovery.html")]
struct RecoveryTemplate {
    chrome: PageChrome,
    form: FlowFormView,
    state: String,
}

pub(crate) async fn recovery(
    State(state): State<AppState>,
    Query(query): Query<FlowQuery>,
    headers: HeaderMap,
    Chrome(chrome): Chrome,
) -> Response {
    let cookie = cookies::cookie_header(&headers);
    let flow_id = query.flow.as_deref();
    let init_url = |return_to: Option<&str>| {
        state.identity.flow_init_url(
            FlowKind::Recovery,
            FlowInit {
                return_to,
                ..Default::default()
            },
        )
    };

    match state
        .identity
        .resolve_flow(FlowKind::Recovery, flow_id, &cookie)
        .await
    {
        FlowOutcome::Init | FlowOutcome::Privileged(_) => {
            Redirect::to(&init_url(query.return_to.as_deref())).into_response()
        }
        FlowOutcome::Reinit { return_to } => {
            let return_to = crate::auth::restart_return_to(
                &state.cfg,
                query.return_to.as_deref(),
                return_to.as_deref(),
            );
            Redirect::to(&init_url(return_to)).into_response()
        }
        FlowOutcome::Ready(flow) => {
            let request = crate::auth::continuing_request(
                &state,
                query.return_to.as_deref().or(flow.return_to.as_deref()),
            )
            .await;
            let chrome =
                crate::auth::themed(&state, &headers, chrome, request.as_ref(), "/recovery").await;
            render_recovery(chrome, &flow, query.return_to.as_deref())
        }
        FlowOutcome::Error(e) => {
            tracing::error!(error = ?e, ?flow_id, "failed to fetch Kratos recovery flow");
            render_error_boundary(
                &state,
                &chrome.locale,
                &crate::i18n::lookup(&chrome.locale, "error-boundary-recovery-title"),
                &crate::i18n::lookup(&chrome.locale, "error-boundary-auth-unavailable-body"),
                "/login",
                crate::i18n::lookup(&chrome.locale, "error-boundary-cta-sign-in"),
            )
            .into_response()
        }
    }
}

fn render_recovery(chrome: PageChrome, flow: &Flow, return_to: Option<&str>) -> Response {
    let form = FlowFormView::from_flow(flow, FlowKind::Recovery, return_to, &chrome.locale);
    render(&RecoveryTemplate {
        chrome,
        form,
        state: flow.state.clone(),
    })
}
