//! Jsonnet request bodies: read at boot, evaluated per send on a thread of their own.

use std::path::Path;
use std::rc::Rc;
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{anyhow, bail};
use base64::Engine as _;
use jrsonnet_evaluator::error::Error as JsonnetError;
use jrsonnet_evaluator::native::NativeCallback;
use jrsonnet_evaluator::{EvaluationState, ManifestFormat, Val};
use jrsonnet_parser::{Param, ParamsDesc};
use serde_json::Value;
use tokio::sync::Semaphore;

/// Jsonnet stack frames one evaluation may use.
const MAX_STACK: usize = 200;

/// Largest body a template may produce, Kratos's `jsonnetsecure` output limit.
const MAX_OUTPUT: usize = 256 * 1024;

/// Native stack of an evaluation thread; [`MAX_STACK`] frames take about 4 MiB in a debug build.
const THREAD_STACK: usize = 16 * 1024 * 1024;

/// Wall-clock budget of one evaluation; a late one is abandoned, its thread runs on to the end.
const TIMEOUT: Duration = Duration::from_secs(5);

/// Evaluations running at once; an abandoned one holds its permit until its thread ends.
const MAX_RUNNING: usize = 16;

static RUNNING: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(MAX_RUNNING)));

/// Shown in error traces instead of the URI, which for `base64://` is the template itself.
const SOURCE_NAME: &str = "body.jsonnet";

/// Kratos skips the call when the template raises exactly this.
const CANCEL: &str = "cancel";

/// What a template produced.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Rendered {
    /// The manifested JSON, the request body.
    Body(String),
    /// The template raised `error "cancel"`: the call is skipped.
    Cancel,
}

/// The template source behind `uri`, `file://<path>` or `base64://<standard base64>`.
pub(super) fn read(uri: &str) -> Result<String, String> {
    let source = if let Some(path) = uri.strip_prefix("file://") {
        std::fs::read_to_string(path).map_err(|e| format!("body {uri:?} can't be read: {e}."))?
    } else if let Some(encoded) = uri.strip_prefix("base64://") {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .map_err(|e| format!("body is not valid base64: {e}."))?;
        String::from_utf8(bytes).map_err(|_| "body is not UTF-8.".to_string())?
    } else {
        return Err("body must start with file:// or base64://.".into());
    };
    // jrsonnet panics while locating a syntax error in an empty source.
    if source.trim().is_empty() {
        return Err("body is empty.".into());
    }
    Ok(source)
}

/// Native name of the `std.parseJson` replacement.
const PARSE_JSON: &str = "forseti_parse_json";

/// jrsonnet 0.4's `std.parseJson` runs its argument as unlimited Jsonnet; this one parses JSON.
mod parse_json {
    #![expect(
        non_local_definitions,
        reason = "jrsonnet-gc 0.4's Trace derive emits its impl inside a const"
    )]

    use std::path::Path;
    use std::rc::Rc;

    use jrsonnet_evaluator::Val;
    use jrsonnet_evaluator::error::{Error as JsonnetError, LocError, Result};
    use jrsonnet_evaluator::native::NativeCallbackHandler;
    use serde_json::Value;

    #[derive(jrsonnet_gc::Trace)]
    #[trivially_drop]
    pub(super) struct ParseJson;

    impl NativeCallbackHandler for ParseJson {
        fn call(&self, _from: Option<Rc<Path>>, args: &[Val]) -> Result<Val> {
            let parsed = match args {
                [Val::Str(s)] => serde_json::from_str::<Value>(s)
                    .map_err(|e| format!("std.parseJson: invalid JSON: {e}")),
                _ => Err("std.parseJson takes one string".to_string()),
            };
            parsed
                .map(|v| Val::from(&v))
                .map_err(|m| LocError::new(JsonnetError::RuntimeError(m.into())))
        }
    }
}

use parse_json::ParseJson;

/// `std` rebound to use [`ParseJson`]; the prefix stays on line 1 so error lines match.
fn with_safe_std(source: &str) -> String {
    format!(
        "(function(std) {source}\n)(std + {{ parseJson(s):: std.native(\"{PARSE_JSON}\")(s) }})"
    )
}

/// Evaluate `source` with `ctx` as the top-level argument and as `std.extVar("ctx")`.
fn evaluate(source: &str, ctx: &Value) -> Result<Rendered, String> {
    let state = EvaluationState::default();
    state.with_stdlib();
    state.set_max_stack(MAX_STACK);
    state.set_manifest_format(ManifestFormat::Json(0));
    state.add_native(
        PARSE_JSON.into(),
        jrsonnet_gc::Gc::new(NativeCallback::new(
            ParamsDesc(Rc::new(vec![Param("s".into(), None)])),
            Box::new(ParseJson),
        )),
    );
    let result = state.run_in_state(|| {
        let ctx = Val::from(ctx);
        state.add_ext_var("ctx".into(), ctx.clone());
        state.add_tla("ctx".into(), ctx);
        let val = state.evaluate_snippet_raw(
            Rc::from(Path::new(SOURCE_NAME)),
            with_safe_std(source).into(),
        )?;
        let val = state.with_tla(val)?;
        state.manifest(val)
    });
    match result {
        Ok(body) if body.len() > MAX_OUTPUT => Err(format!(
            "the body is {} bytes, more than the {MAX_OUTPUT} allowed.",
            body.len()
        )),
        Ok(body) => Ok(Rendered::Body(body.to_string())),
        Err(e) if matches!(e.error(), JsonnetError::RuntimeError(m) if &**m == CANCEL) => {
            Ok(Rendered::Cancel)
        }
        Err(e) => Err(state.stringify_err(&e)),
    }
}

/// Tokio's 2 MiB blocking threads overflow before [`MAX_STACK`] frames, which aborts the process.
fn on_eval_thread(f: impl FnOnce() + Send + 'static) -> std::io::Result<()> {
    std::thread::Builder::new()
        .name("hook-jsonnet".into())
        .stack_size(THREAD_STACK)
        .spawn(f)
        .map(drop)
}

/// The boot check: [`evaluate`] on an evaluation thread, without a timeout or a [`RUNNING`] permit.
pub(crate) fn check(source: &str, ctx: Value) -> Result<Rendered, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let source = source.to_string();
    on_eval_thread(move || drop(tx.send(evaluate(&source, &ctx))))
        .map_err(|e| format!("no evaluation thread: {e}"))?;
    rx.recv()
        .map_err(|_| "the evaluation panicked".to_string())?
}

/// [`evaluate`] on an evaluation thread; waiting for a permit and evaluating share [`TIMEOUT`].
pub(super) async fn render(source: Arc<str>, ctx: Value) -> anyhow::Result<Rendered> {
    render_within(source, ctx, TIMEOUT, &RUNNING).await
}

async fn render_within(
    source: Arc<str>,
    ctx: Value,
    timeout: Duration,
    running: &Arc<Semaphore>,
) -> anyhow::Result<Rendered> {
    let deadline = tokio::time::Instant::now() + timeout;
    let Ok(permit) = tokio::time::timeout_at(deadline, running.clone().acquire_owned()).await
    else {
        bail!("no hook body evaluation slot was free within {timeout:?}");
    };
    let permit = permit?;
    let (tx, rx) = tokio::sync::oneshot::channel();
    on_eval_thread(move || {
        let _permit = permit;
        drop(tx.send(evaluate(&source, &ctx)));
    })?;
    match tokio::time::timeout_at(deadline, rx).await {
        Err(_) => bail!("the body template ran longer than {timeout:?}"),
        Ok(Err(_)) => bail!("the body template panicked"),
        Ok(Ok(rendered)) => rendered.map_err(|e| anyhow!("the body template failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn body(source: &str, ctx: &Value) -> String {
        match evaluate(source, ctx) {
            Ok(Rendered::Body(b)) => b,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn ctx_is_the_top_level_argument_and_an_ext_var() {
        let ctx = json!({ "identity": { "id": "i-1" } });
        assert_eq!(
            body("function(ctx) { id: ctx.identity.id }", &ctx),
            r#"{"id": "i-1"}"#
        );
        assert_eq!(
            body("{ id: std.extVar('ctx').identity.id }", &ctx),
            r#"{"id": "i-1"}"#
        );
    }

    #[test]
    fn error_cancel_skips_the_call_and_other_errors_fail() {
        let ctx = json!({ "flow": { "id": "f" } });
        let cancel = "function(ctx) if ctx.flow.id == 'f' then error 'cancel' else {}";
        assert_eq!(evaluate(cancel, &ctx), Ok(Rendered::Cancel));
        let err = evaluate("function(ctx) error 'cancelled'", &ctx).unwrap_err();
        assert!(err.contains("cancelled"), "{err}");
        let err = evaluate("function(ctx) ctx.missing", &ctx).unwrap_err();
        assert!(err.contains("missing"), "{err}");
        let err = evaluate("function(ctx) {", &ctx).unwrap_err();
        assert!(err.contains("syntax error"), "{err}");
    }

    #[test]
    fn imports_are_refused() {
        let dir = crate::identity_native::mail_templates::Scratch::new();
        let lib = dir.0.join("lib.libsonnet");
        std::fs::write(&lib, "{ a: 1 }").unwrap();
        for source in [
            format!("import '{}'", lib.display()),
            format!("importstr '{}'", lib.display()),
            "function(ctx) import 'lib.libsonnet'".to_string(),
        ] {
            let err = evaluate(&source, &json!({})).unwrap_err();
            assert!(err.contains("imports is not supported"), "{source}: {err}");
        }
    }

    #[tokio::test]
    async fn deep_recursion_stops_at_the_stack_limit() {
        let recurse = |n: u32| {
            format!("local f(n) = if n == 0 then 0 else 1 + f(n - 1); function(ctx) f({n})")
        };
        for deep in [
            recurse(100_000),
            "local f(n) = if n == 0 then {} else { a: f(n - 1) }; function(ctx) f(100000)".into(),
        ] {
            let err = check(&deep, json!({})).unwrap_err();
            assert!(err.contains("stack overflow"), "{err}");
            let err = render(Arc::from(deep.as_str()), json!({}))
                .await
                .unwrap_err();
            assert!(err.to_string().contains("stack overflow"), "{err}");
        }
        assert_eq!(
            check(&recurse(150), json!({})),
            Ok(Rendered::Body("150".into()))
        );
    }

    #[test]
    fn output_over_the_cap_is_refused() {
        let at_cap = format!("function(ctx) std.repeat('a', {})", MAX_OUTPUT - 2);
        assert_eq!(body(&at_cap, &json!({})).len(), MAX_OUTPUT);
        let over = format!("function(ctx) std.repeat('a', {})", MAX_OUTPUT - 1);
        let err = evaluate(&over, &json!({})).unwrap_err();
        assert!(err.contains("more than the 262144 allowed"), "{err}");
    }

    #[test]
    fn read_takes_file_and_base64_uris() {
        let dir = crate::identity_native::mail_templates::Scratch::new();
        let path = dir.0.join("body.jsonnet");
        std::fs::write(&path, "function(ctx) {}").unwrap();
        assert_eq!(
            read(&format!("file://{}", path.display())).unwrap(),
            "function(ctx) {}"
        );
        let encoded = base64::engine::general_purpose::STANDARD.encode("function(ctx) {}");
        assert_eq!(
            read(&format!("base64://{encoded}")).unwrap(),
            "function(ctx) {}"
        );

        let missing = read(&format!("file://{}", dir.0.join("none").display())).unwrap_err();
        assert!(missing.contains("can't be read"), "{missing}");
        assert!(
            read("base64://!!")
                .unwrap_err()
                .contains("not valid base64")
        );
        let latin1 = base64::engine::general_purpose::STANDARD.encode([0xff, 0xfe]);
        assert_eq!(
            read(&format!("base64://{latin1}")).unwrap_err(),
            "body is not UTF-8."
        );
        let blank = base64::engine::general_purpose::STANDARD.encode("  \n");
        assert_eq!(
            read(&format!("base64://{blank}")).unwrap_err(),
            "body is empty."
        );
        assert_eq!(
            read("https://example.com/body.jsonnet").unwrap_err(),
            "body must start with file:// or base64://."
        );
    }

    #[tokio::test]
    async fn render_evaluates_off_the_runtime() {
        let rendered = render(Arc::from("function(ctx) ctx"), json!({ "a": [1, 2.5] }))
            .await
            .unwrap();
        assert_eq!(rendered, Rendered::Body(r#"{"a": [1,2.5]}"#.into()));
        let err = render(Arc::from("function(ctx) ctx.b"), json!({}))
            .await
            .unwrap_err();
        assert!(
            err.to_string().starts_with("the body template failed"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn a_slow_template_is_abandoned_at_the_timeout() {
        let slow = "function(ctx) std.length(std.makeArray(2000000, function(i) i * 2))";
        let running = Arc::new(Semaphore::new(1));
        let err = render_within(
            Arc::from(slow),
            json!({}),
            Duration::from_millis(1),
            &running,
        )
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "the body template ran longer than 1ms");
    }

    #[tokio::test]
    async fn an_abandoned_evaluation_holds_its_slot_until_it_ends() {
        let running = Arc::new(Semaphore::new(1));
        let slow = "function(ctx) std.length(std.makeArray(500000, function(i) i * 2))";
        let quick = |timeout| render_within(Arc::from("{}"), json!({}), timeout, &running);
        let err = render_within(
            Arc::from(slow),
            json!({}),
            Duration::from_millis(1),
            &running,
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("ran longer"), "{err}");
        assert_eq!(
            quick(Duration::from_millis(1))
                .await
                .unwrap_err()
                .to_string(),
            "no hook body evaluation slot was free within 1ms"
        );
        let freed = tokio::time::timeout(Duration::from_secs(60), async {
            while running.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(freed.is_ok(), "the slot was never released");
        assert_eq!(quick(TIMEOUT).await.unwrap(), Rendered::Body("{}".into()));
    }

    #[tokio::test]
    async fn a_render_waits_for_a_slot_to_free() {
        let running = Arc::new(Semaphore::new(1));
        let held = running.clone().acquire_owned().await.unwrap();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            drop(held);
        });
        let rendered = render_within(Arc::from("{}"), json!({}), TIMEOUT, &running).await;
        assert_eq!(rendered.unwrap(), Rendered::Body("{}".into()));
    }

    #[test]
    fn std_keeps_its_other_functions_and_line_numbers() {
        assert_eq!(
            body(
                "function(ctx) std.join(',', std.map(std.toString, [1, 2]))",
                &json!({})
            ),
            r#""1,2""#
        );
        let err = evaluate("function(ctx)\n\n  ctx.missing", &json!({})).unwrap_err();
        assert!(err.contains("body.jsonnet:3"), "{err}");
    }

    /// Prints the wall time of one send-path evaluation, stdlib parse included.
    #[test]
    #[ignore = "timing probe, run by hand"]
    fn evaluation_time() {
        let ctx = super::super::ctx::sample(
            crate::backend::identity::FlowKind::Login,
            crate::config::HookWhen::After,
        );
        let source = "function(ctx) { identity_id: ctx.identity.id, email: ctx.identity.traits.email, \
                      aal: ctx.session.authenticator_assurance_level, headers: std.objectFields(ctx.request_headers) }";
        for run in ["first", "second"] {
            let start = std::time::Instant::now();
            check(source, ctx.clone()).unwrap();
            eprintln!("{run}: {:?}", start.elapsed());
        }
    }
}
