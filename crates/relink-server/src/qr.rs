//! `GET /v1/links/{code}/qr`: a link's short URL as a QR code, drawn by
//! [`relink_core::qr`] as SVG or PNG. The symbol holds the short URL
//! exactly as the link's view gives it (on its custom domain if it has
//! one), so a scan is an ordinary click and the link can change its
//! destinations without the printed code changing.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use relink_core::qr::{DEFAULT_BORDER, DEFAULT_SCALE, EcLevel, QrCode, Render, Rgb};
use serde::Deserialize;

use crate::api::{ApiError, LinkView, StrictQuery, domain_param};
use crate::server::App;
use crate::tenant::{Allowed, LinksRead};

/// What the route draws.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    #[default]
    Svg,
    Png,
}

/// The query string of `GET /v1/links/{code}/qr`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QrQuery {
    pub domain: Option<String>,
    pub format: Option<Format>,
    /// `L`, `M` (the default), `Q` or `H`.
    pub ec: Option<String>,
    /// Quiet zone in modules, 0 to 16 (default 4).
    pub border: Option<u8>,
    /// Pixels per module, 1 to 32 (default 8).
    pub scale: Option<u8>,
    /// `#rgb` or `#rrggbb`; black and white by default.
    pub dark: Option<String>,
    pub light: Option<String>,
}

/// The level and drawing options a query asks for, checked.
pub fn options(q: &QrQuery) -> Result<(EcLevel, Render), ApiError> {
    let ec = match &q.ec {
        None => EcLevel::Medium,
        Some(s) => s
            .parse()
            .map_err(|e: relink_core::qr::QrError| ApiError::invalid(format!("ec: {e}")))?,
    };
    let color = |name: &str, raw: &Option<String>, default: Rgb| match raw {
        None => Ok(default),
        Some(s) => s
            .parse::<Rgb>()
            .map_err(|e| ApiError::invalid(format!("{name}: {e}"))),
    };
    let render = Render {
        border: q.border.unwrap_or(DEFAULT_BORDER),
        scale: q.scale.unwrap_or(DEFAULT_SCALE),
        dark: color("dark", &q.dark, Rgb(0, 0, 0))?,
        light: color("light", &q.light, Rgb(255, 255, 255))?,
    };
    if render.dark == render.light {
        return Err(ApiError::invalid("dark and light must differ"));
    }
    Ok((ec, render))
}

/// Draws `text` as asked: the content type and the body.
pub fn draw(
    text: &str,
    format: Format,
    ec: EcLevel,
    render: &Render,
) -> Result<(&'static str, Vec<u8>), ApiError> {
    let code = QrCode::encode(text.as_bytes(), ec).map_err(|e| ApiError::invalid(e.to_string()))?;
    let invalid = |e: relink_core::qr::QrError| ApiError::invalid(e.to_string());
    Ok(match format {
        Format::Svg => (
            "image/svg+xml",
            code.to_svg(render).map_err(invalid)?.into_bytes(),
        ),
        Format::Png => ("image/png", code.to_png(render).map_err(invalid)?),
    })
}

/// `GET /v1/links/{code}/qr`.
pub async fn link_qr(
    State(app): State<Arc<App>>,
    ws: Allowed<LinksRead>,
    Path(code): Path<String>,
    StrictQuery(q): StrictQuery<QrQuery>,
) -> Result<Response, ApiError> {
    // Options first: a bad query is 400 whether or not the link exists.
    let (ec, render) = options(&q)?;
    let format = q.format.unwrap_or_default();
    let domain = domain_param(q.domain);
    let link = app.db.tenant(ws.id).link(&code, domain.as_deref()).await?;
    let view = LinkView::new(&link, &app.cfg.public_base_url);
    let (content_type, body) = draw(&view.short_url, format, ec, &render)?;
    let ext = match format {
        Format::Svg => "svg",
        Format::Png => "png",
    };
    // Codes are letters, digits, `-` and `_`, so the name needs no quoting
    // beyond the quotes.
    let disposition = HeaderValue::from_str(&format!("inline; filename=\"{}.{ext}\"", link.code))
        .unwrap_or(HeaderValue::from_static("inline"));
    Ok((
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CONTENT_DISPOSITION, disposition),
            // The symbol only changes with the short URL, but a deleted
            // link must stop answering: cache it briefly, privately.
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=300"),
            ),
            // An SVG opened on its own is a document: let it run nothing.
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'; sandbox"),
            ),
            (
                header::X_CONTENT_TYPE_OPTIONS,
                HeaderValue::from_static("nosniff"),
            ),
        ],
        body,
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(pairs: &str) -> Result<QrQuery, String> {
        let uri: axum::http::Uri = format!("/qr?{pairs}").parse().unwrap();
        axum::extract::Query::<QrQuery>::try_from_uri(&uri)
            .map(|q| q.0)
            .map_err(|e| e.to_string())
    }

    fn query(pairs: &str) -> QrQuery {
        parse(pairs).unwrap()
    }

    #[test]
    fn defaults_are_medium_black_on_white() {
        let (ec, render) = options(&QrQuery::default()).unwrap();
        assert_eq!(ec, EcLevel::Medium);
        assert_eq!(render, Render::default());
        assert_eq!(query("").format.unwrap_or_default(), Format::Svg);
    }

    #[test]
    fn options_are_parsed_and_checked() {
        let (ec, render) =
            options(&query("ec=h&border=0&scale=2&dark=%23123&light=%23ffeedd")).unwrap();
        assert_eq!(ec, EcLevel::High);
        assert_eq!(
            render,
            Render {
                border: 0,
                scale: 2,
                dark: Rgb(0x11, 0x22, 0x33),
                light: Rgb(0xff, 0xee, 0xdd),
            }
        );
        assert_eq!(query("format=png").format, Some(Format::Png));
        assert!(parse("format=gif").is_err());
        assert!(parse("size=3").is_err());
        for bad in [
            "ec=X",
            "dark=red",
            "light=%2312",
            "dark=%23fff&light=%23FFF",
        ] {
            assert!(options(&query(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn draws_both_formats_and_refuses_bad_renders() {
        let render = Render::default();
        let (ct, svg) = draw(
            "https://s.example/abc",
            Format::Svg,
            EcLevel::Medium,
            &render,
        )
        .unwrap();
        assert_eq!(ct, "image/svg+xml");
        assert!(svg.starts_with(b"<svg "));
        let (ct, png) = draw("https://s.example/abc", Format::Png, EcLevel::Low, &render).unwrap();
        assert_eq!(ct, "image/png");
        assert_eq!(&png[..8], b"\x89PNG\r\n\x1a\n");
        let huge = Render {
            scale: 33,
            ..Render::default()
        };
        assert!(draw("x", Format::Svg, EcLevel::Low, &huge).is_err());
        assert!(draw("x", Format::Png, EcLevel::Low, &huge).is_err());
        let long = "x".repeat(3000);
        assert!(draw(&long, Format::Svg, EcLevel::High, &render).is_err());
    }
}
