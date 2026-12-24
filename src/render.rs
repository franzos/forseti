//! Funnel every askama `Template` through one `Response`-returning chokepoint.
//!
//! Collapsing handlers to a single `Response` return type (render to `String`, wrap in `Html`) bounds the
//! per-route `IntoResponse` trait inference cost under axum 0.8, keeping `cargo check` tractable. Render
//! failures (vanishingly rare; askama catches most at compile time) log the template type name and 500.

use axum::{
    http::StatusCode,
    response::{Html, IntoResponse, Response},
};

/// Render an askama template to a `Response`. Errors fall through to a 500
/// with a generic body; the underlying error is logged with full context.
pub fn render<T: askama::Template>(tpl: &T) -> Response {
    match tpl.render() {
        Ok(html) => Html(html).into_response(),
        Err(err) => {
            tracing::error!(
                error = ?err,
                template = std::any::type_name::<T>(),
                "template render failed"
            );
            (StatusCode::INTERNAL_SERVER_ERROR, "render error").into_response()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    fn html_files(dir: &Path, out: &mut Vec<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                html_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "html") {
                out.push(path);
            }
        }
    }

    // Browsers decode HTML entities before compiling a handler, so Askama's escaping doesn't protect one.
    #[test]
    fn no_inline_handler_interpolates_a_template_value() {
        let handler = regex::Regex::new(
            r#"(?is)\bon[a-z]+\s*=\s*("(?:\{\{.*?\}\}|\{%.*?%\}|[^"])*"|'(?:\{\{.*?\}\}|\{%.*?%\}|[^'])*'|\{[{%][^>]*)"#,
        )
        .unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("templates");
        let mut files = Vec::new();
        html_files(&root, &mut files);

        let mut seen = 0;
        let mut offenders = Vec::new();
        for path in &files {
            let file = path.strip_prefix(&root).unwrap();
            let source = std::fs::read_to_string(path).unwrap();
            for found in handler.captures_iter(&source) {
                seen += 1;
                let value = &found[1];
                let flow_node_js =
                    file == Path::new("partials/flow_node.html") && value == r#""{{ js }}""#;
                if (value.contains("{{") || value.contains("{%")) && !flow_node_js {
                    offenders.push(format!("{}: {value}", file.display()));
                }
            }
        }
        assert!(seen > 0, "no inline handler found under templates/");
        assert!(offenders.is_empty(), "{offenders:#?}");
    }
}
