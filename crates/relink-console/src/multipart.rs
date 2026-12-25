//! A streaming reader of `multipart/form-data` (RFC 7578), for the import
//! form's file upload.
//!
//! The console's forms are plain HTML, and a browser sends a file only as
//! `multipart/form-data`. An import can be hundreds of megabytes, so the
//! file is never held in memory: the fields before it (the CSRF token and
//! the format) are read whole, each bounded, and the file's part is then
//! handed on as a stream of pieces that ends where its closing boundary
//! begins. A body that ends before that boundary is an error, never a
//! shorter file, so a cut-off upload cannot import part of a file.
//!
//! Only what browsers send is read: parts with a `Content-Disposition:
//! form-data` header naming the field, in the order of the form. Headers
//! other than `Content-Disposition` and `Content-Type` are skipped, and
//! nothing after the file is read.

use std::fmt;

use axum::body::Bytes;
use futures_util::{Stream, StreamExt};

/// The longest boundary RFC 2046 allows.
pub const MAX_BOUNDARY: usize = 70;
/// The most bytes of headers one part may have.
pub const MAX_PART_HEADERS: usize = 8 * 1024;
/// The most bytes of preamble before the first boundary.
pub const MAX_PREAMBLE: usize = 8 * 1024;

/// Why a body could not be read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MultipartError {
    /// The request is not `multipart/form-data` with a usable boundary.
    NotMultipart,
    /// The body does not follow the format, with what is wrong.
    Malformed(&'static str),
    /// A field before the file is longer than its limit.
    FieldTooLong(String),
    /// The body ended before the closing boundary.
    CutShort,
    /// The body could not be read.
    Read,
}

impl fmt::Display for MultipartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MultipartError::NotMultipart => {
                f.write_str("the form must be sent as multipart/form-data")
            }
            MultipartError::Malformed(what) => write!(f, "the form could not be read: {what}"),
            MultipartError::FieldTooLong(name) => write!(f, "the form's {name} field is too long"),
            MultipartError::CutShort => f.write_str("the upload was cut short"),
            MultipartError::Read => f.write_str("the upload could not be read"),
        }
    }
}

impl std::error::Error for MultipartError {}

/// The boundary of a `multipart/form-data` content type, if it is one.
pub fn boundary(content_type: &str) -> Option<String> {
    let mut params = content_type.split(';');
    let media = params.next()?.trim();
    if !media.eq_ignore_ascii_case("multipart/form-data") {
        return None;
    }
    params.find_map(|p| {
        let (k, v) = p.split_once('=')?;
        if !k.trim().eq_ignore_ascii_case("boundary") {
            return None;
        }
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|v| v.strip_suffix('"'))
            .unwrap_or(v);
        let ok = !v.is_empty()
            && v.len() <= MAX_BOUNDARY
            && v.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
            && !v.ends_with(' ');
        ok.then(|| v.to_owned())
    })
}

/// A part's headers: the field's name, the file name if it is a file, and
/// its content type if given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub name: String,
    pub filename: Option<String>,
    pub content_type: Option<String>,
}

/// One `key=value` parameter of a header, with a quoted value unescaped.
/// Browsers escape `"` in names as `%22`, which is kept as it is.
fn header_param(header: &str, key: &str) -> Option<String> {
    let mut rest = header;
    while let Some(i) = rest.find(';') {
        rest = rest[i + 1..].trim_start();
        let (k, v) = rest.split_once('=')?;
        let v = v.trim_start();
        let (value, after) = if let Some(q) = v.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = q.char_indices();
            let mut end = None;
            while let Some((j, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            out.push(n);
                        }
                    }
                    '"' => {
                        end = Some(j + 1);
                        break;
                    }
                    c => out.push(c),
                }
            }
            (out, &q[end?..])
        } else {
            let end = v.find(';').unwrap_or(v.len());
            (v[..end].trim().to_owned(), &v[end..])
        };
        if k.trim().eq_ignore_ascii_case(key) {
            return Some(value);
        }
        rest = after;
    }
    None
}

fn parse_part(block: &[u8]) -> Result<Part, MultipartError> {
    let text = std::str::from_utf8(block)
        .map_err(|_| MultipartError::Malformed("a part's headers are not UTF-8"))?;
    let mut part: Option<Part> = None;
    let mut content_type = None;
    for line in text.split("\r\n").filter(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or(MultipartError::Malformed("a part's header has no colon"))?;
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("content-disposition") {
            let kind = value.split(';').next().unwrap_or("").trim();
            if !kind.eq_ignore_ascii_case("form-data") {
                return Err(MultipartError::Malformed("a part is not form-data"));
            }
            let field = header_param(value, "name")
                .ok_or(MultipartError::Malformed("a part has no field name"))?;
            part = Some(Part {
                name: field,
                filename: header_param(value, "filename"),
                content_type: None,
            });
        } else if name.trim().eq_ignore_ascii_case("content-type") {
            content_type = Some(value.to_owned());
        }
    }
    let mut part = part.ok_or(MultipartError::Malformed(
        "a part has no Content-Disposition",
    ))?;
    part.content_type = content_type;
    Ok(part)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    let mut i = 0;
    while i <= last_start {
        i += haystack[i..=last_start].iter().position(|&b| b == first)?;
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Where the reader is in the body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum At {
    /// Before the first boundary.
    Start,
    /// Just after a boundary line: a part's headers come next.
    Headers,
    /// In a part's content.
    Content,
    /// After the closing boundary, or after an error.
    End,
}

/// Reads a `multipart/form-data` body from a stream of pieces, a part at a
/// time.
pub struct Multipart<S> {
    src: S,
    /// `\r\n--boundary`: what ends a part's content.
    delimiter: Vec<u8>,
    /// Bytes read and not yet given out.
    buf: Vec<u8>,
    eof: bool,
    at: At,
}

impl<S, E> Multipart<S>
where
    S: Stream<Item = Result<Bytes, E>> + Unpin,
{
    pub fn new(src: S, boundary: &str) -> Multipart<S> {
        let mut delimiter = b"\r\n--".to_vec();
        delimiter.extend_from_slice(boundary.as_bytes());
        Multipart {
            src,
            delimiter,
            // The first boundary need not follow a line break; one is
            // put in front so that it reads like every other.
            buf: b"\r\n".to_vec(),
            eof: false,
            at: At::Start,
        }
    }

    /// Reads another piece into the buffer; false at the end of the body.
    async fn fill(&mut self) -> Result<bool, MultipartError> {
        if self.eof {
            return Ok(false);
        }
        loop {
            match self.src.next().await {
                None => {
                    self.eof = true;
                    return Ok(false);
                }
                Some(Err(_)) => {
                    self.at = At::End;
                    return Err(MultipartError::Read);
                }
                Some(Ok(b)) if b.is_empty() => {}
                Some(Ok(b)) => {
                    self.buf.extend_from_slice(&b);
                    return Ok(true);
                }
            }
        }
    }

    fn fail(&mut self, e: MultipartError) -> MultipartError {
        self.at = At::End;
        self.buf = Vec::new();
        e
    }

    /// After a delimiter: `--` ends the body, a line break starts a part.
    /// Whitespace before the line break is transport padding.
    async fn after_delimiter(&mut self) -> Result<(), MultipartError> {
        loop {
            let pad = self
                .buf
                .iter()
                .take_while(|&&b| b == b' ' || b == b'\t')
                .count();
            if self.buf.len() >= pad + 2 {
                let next = &self.buf[pad..pad + 2];
                if next == b"--" {
                    self.at = At::End;
                    self.buf.clear();
                    return Ok(());
                }
                if next == b"\r\n" {
                    self.buf.drain(..pad + 2);
                    self.at = At::Headers;
                    return Ok(());
                }
                return Err(self.fail(MultipartError::Malformed(
                    "a boundary is followed by something else",
                )));
            }
            if pad > 256 {
                return Err(self.fail(MultipartError::Malformed("too much padding")));
            }
            if !self.fill().await? {
                return Err(self.fail(MultipartError::CutShort));
            }
        }
    }

    /// The next part's headers, skipping what is left of the part before;
    /// `None` after the closing boundary.
    pub async fn next_part(&mut self) -> Result<Option<Part>, MultipartError> {
        loop {
            match self.at {
                At::End => return Ok(None),
                At::Start => {
                    match find(&self.buf, &self.delimiter) {
                        Some(i) => {
                            self.buf.drain(..i + self.delimiter.len());
                            self.after_delimiter().await?;
                            continue;
                        }
                        None if self.buf.len() > MAX_PREAMBLE + self.delimiter.len() => {
                            return Err(self
                                .fail(MultipartError::Malformed("the first boundary is missing")));
                        }
                        None => {}
                    }
                    if !self.fill().await? {
                        return Err(self.fail(MultipartError::CutShort));
                    }
                }
                At::Content => while self.content_piece().await?.is_some() {},
                At::Headers => {
                    // A part with no headers at all.
                    if self.buf.starts_with(b"\r\n") {
                        return Err(self.fail(MultipartError::Malformed(
                            "a part has no Content-Disposition",
                        )));
                    }
                    if let Some(i) = find(&self.buf, b"\r\n\r\n")
                        && i <= MAX_PART_HEADERS
                    {
                        let block: Vec<u8> = self.buf.drain(..i + 4).collect();
                        let part = parse_part(&block[..i]).map_err(|e| self.fail(e))?;
                        self.at = At::Content;
                        return Ok(Some(part));
                    }
                    if self.buf.len() > MAX_PART_HEADERS {
                        return Err(
                            self.fail(MultipartError::Malformed("a part's headers are too long"))
                        );
                    }
                    if !self.fill().await? {
                        return Err(self.fail(MultipartError::CutShort));
                    }
                }
            }
        }
    }

    /// The next piece of the current part's content; `None` once it has
    /// ended at its boundary. A body that ends first is
    /// [`MultipartError::CutShort`].
    pub async fn content_piece(&mut self) -> Result<Option<Bytes>, MultipartError> {
        // Content is given out once at least this much is buffered, less
        // what could be the start of the delimiter.
        const PIECE: usize = 16 * 1024;
        loop {
            if self.at != At::Content {
                return Ok(None);
            }
            if let Some(i) = find(&self.buf, &self.delimiter) {
                let rest = self.buf.split_off(i + self.delimiter.len());
                let mut piece = std::mem::replace(&mut self.buf, rest);
                piece.truncate(i);
                // Moves past the boundary, so the next call answers `None`.
                self.after_delimiter().await?;
                if piece.is_empty() {
                    return Ok(None);
                }
                return Ok(Some(Bytes::from(piece)));
            }
            let keep = self.delimiter.len() - 1;
            if self.buf.len() >= PIECE + keep {
                let rest = self.buf.split_off(self.buf.len() - keep);
                let piece = std::mem::replace(&mut self.buf, rest);
                return Ok(Some(Bytes::from(piece)));
            }
            if !self.fill().await? {
                return Err(self.fail(MultipartError::CutShort));
            }
        }
    }

    /// The current part's content as text, at most `max` bytes, for a
    /// field before the file.
    pub async fn text(&mut self, name: &str, max: usize) -> Result<String, MultipartError> {
        let mut out = Vec::new();
        while let Some(piece) = self.content_piece().await? {
            if out.len() + piece.len() > max {
                return Err(self.fail(MultipartError::FieldTooLong(name.to_owned())));
            }
            out.extend_from_slice(&piece);
        }
        String::from_utf8(out)
            .map_err(|_| self.fail(MultipartError::Malformed("a field is not UTF-8")))
    }

    /// The current part's content as a stream, which ends at its boundary
    /// or with the error that stopped it. Nothing after the part is read.
    pub fn into_content(self) -> impl Stream<Item = Result<Bytes, MultipartError>> + Send
    where
        S: Send + 'static,
        E: 'static,
    {
        futures_util::stream::unfold(Some(self), |state| async move {
            let mut m = state?;
            match m.content_piece().await {
                Ok(Some(piece)) => Some((Ok(piece), Some(m))),
                Ok(None) => None,
                Err(e) => Some((Err(e), None)),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Src = futures_util::stream::Iter<std::vec::IntoIter<Result<Bytes, ()>>>;

    fn src(pieces: &[&[u8]]) -> Src {
        let v: Vec<Result<Bytes, ()>> = pieces
            .iter()
            .map(|p| Ok(Bytes::copy_from_slice(p)))
            .collect();
        futures_util::stream::iter(v)
    }

    /// Every part as (headers, content), or the first error.
    async fn read_all(
        pieces: &[&[u8]],
        boundary: &str,
    ) -> Result<Vec<(Part, Vec<u8>)>, MultipartError> {
        let mut m = Multipart::new(src(pieces), boundary);
        let mut parts = Vec::new();
        while let Some(p) = m.next_part().await? {
            let mut content = Vec::new();
            while let Some(c) = m.content_piece().await? {
                content.extend_from_slice(&c);
            }
            parts.push((p, content));
        }
        Ok(parts)
    }

    const FORM: &[u8] = b"preamble to skip\r\n--XyZ\r\n\
Content-Disposition: form-data; name=\"csrf\"\r\n\r\n\
tok\r\n--XyZ\r\n\
content-disposition: form-data; name=\"format\"\r\n\r\n\
\r\n--XyZ  \r\n\
Content-Disposition: form-data; name=\"file\"; filename=\"a \\\"b\\\".csv\"\r\n\
Content-Type: text/csv\r\n\r\n\
url\r\nhttps://a.test/--XyZ\r\n\r\n-XyZ-\r\n--XyZ--\r\nepilogue";

    fn expected() -> Vec<(Part, Vec<u8>)> {
        let field = |name: &str| Part {
            name: name.into(),
            filename: None,
            content_type: None,
        };
        vec![
            (field("csrf"), b"tok".to_vec()),
            (field("format"), Vec::new()),
            (
                Part {
                    name: "file".into(),
                    filename: Some("a \"b\".csv".into()),
                    content_type: Some("text/csv".into()),
                },
                b"url\r\nhttps://a.test/--XyZ\r\n\r\n-XyZ-".to_vec(),
            ),
        ]
    }

    #[tokio::test]
    async fn reads_parts_however_the_body_is_cut() {
        assert_eq!(read_all(&[FORM], "XyZ").await.unwrap(), expected());
        for cut in 0..=FORM.len() {
            let parts = read_all(&[&FORM[..cut], &FORM[cut..]], "XyZ").await;
            assert_eq!(parts.unwrap(), expected(), "cut {cut}");
        }
        let bytes: Vec<&[u8]> = FORM.chunks(1).collect();
        assert_eq!(read_all(&bytes, "XyZ").await.unwrap(), expected());
    }

    #[tokio::test]
    async fn a_body_cut_short_is_an_error_not_a_shorter_file() {
        // Anywhere before the file's closing boundary is complete.
        let end = find(FORM, b"-\r\n--XyZ--").unwrap() + 1 + b"\r\n--XyZ".len() + 1;
        for cut in 0..=end {
            let r = read_all(&[&FORM[..cut]], "XyZ").await;
            assert_eq!(r, Err(MultipartError::CutShort), "cut {cut}");
        }
        assert!(read_all(&[&FORM[..end + 1]], "XyZ").await.is_ok());
    }

    #[tokio::test]
    async fn large_content_streams_in_pieces() {
        let file: Vec<u8> = (0..200_000u32)
            .map(|i| b"ab\r\n-"[i as usize % 5])
            .collect();
        let mut body =
            b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"f\"\r\n\r\n"
                .to_vec();
        body.extend_from_slice(&file);
        body.extend_from_slice(b"\r\n--b--");
        let pieces: Vec<&[u8]> = body.chunks(4096).collect();
        let mut m = Multipart::new(src(&pieces), "b");
        let part = m.next_part().await.unwrap().unwrap();
        assert_eq!(part.filename.as_deref(), Some("f"));
        let mut got = Vec::new();
        let mut largest = 0;
        let mut stream = std::pin::pin!(m.into_content());
        while let Some(piece) = stream.next().await {
            let piece = piece.unwrap();
            largest = largest.max(piece.len());
            got.extend_from_slice(&piece);
        }
        assert_eq!(got, file);
        assert!(largest < 24 * 1024, "{largest}");
    }

    #[tokio::test]
    async fn the_content_stream_ends_with_the_error() {
        let body = b"--b\r\nContent-Disposition: form-data; name=\"file\"\r\n\r\nabc";
        let mut m = Multipart::new(src(&[body]), "b");
        m.next_part().await.unwrap().unwrap();
        let items: Vec<_> = m.into_content().collect().await;
        assert_eq!(items, vec![Err(MultipartError::CutShort)]);
        // A source that fails.
        let failing = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(
                b"--b\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nab",
            )),
            Err(()),
        ]);
        let mut m = Multipart::new(failing, "b");
        m.next_part().await.unwrap().unwrap();
        assert_eq!(m.content_piece().await, Err(MultipartError::Read));
        assert_eq!(m.next_part().await, Ok(None));
    }

    #[tokio::test]
    async fn text_fields_are_bounded() {
        let body =
            b"--b\r\nContent-Disposition: form-data; name=\"csrf\"\r\n\r\n0123456789\r\n--b--";
        let mut m = Multipart::new(src(&[body]), "b");
        m.next_part().await.unwrap().unwrap();
        assert_eq!(m.text("csrf", 10).await.unwrap(), "0123456789");
        let mut m = Multipart::new(src(&[body]), "b");
        m.next_part().await.unwrap().unwrap();
        assert_eq!(
            m.text("csrf", 9).await,
            Err(MultipartError::FieldTooLong("csrf".into()))
        );
        let bad = b"--b\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\n\xff\r\n--b--";
        let mut m = Multipart::new(src(&[bad]), "b");
        m.next_part().await.unwrap().unwrap();
        assert!(matches!(
            m.text("x", 10).await,
            Err(MultipartError::Malformed(_))
        ));
    }

    #[tokio::test]
    async fn malformed_bodies() {
        let cases: [(&[u8], &str); 7] = [
            (b"--b\r\n\r\nno headers\r\n--b--", "no Content-Disposition"),
            (
                b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n--b--",
                "no Content-Disposition",
            ),
            (
                b"--b\r\nContent-Disposition: attachment; name=\"a\"\r\n\r\nx\r\n--b--",
                "not form-data",
            ),
            (
                b"--b\r\nContent-Disposition: form-data\r\n\r\nx\r\n--b--",
                "no field name",
            ),
            (b"--b\r\nno colon\r\n\r\nx\r\n--b--", "no colon"),
            (b"--bX\r\n", "followed by something else"),
            (
                b"--b\r\nContent-Disposition: form-data; name=\"\xff\"\r\n\r\n",
                "not UTF-8",
            ),
        ];
        for (body, what) in cases {
            let r = read_all(&[body], "b").await;
            match r {
                Err(MultipartError::Malformed(m)) => assert!(m.contains(what), "{m} for {what}"),
                other => panic!("{what}: {other:?}"),
            }
        }
        let long_headers = format!("--b\r\nX: {}\r\n\r\n", "a".repeat(MAX_PART_HEADERS));
        assert!(matches!(
            read_all(&[long_headers.as_bytes()], "b").await,
            Err(MultipartError::Malformed(m)) if m.contains("too long")
        ));
        let preamble = "x".repeat(MAX_PREAMBLE + 100);
        assert!(matches!(
            read_all(&[preamble.as_bytes()], "b").await,
            Err(MultipartError::Malformed(m)) if m.contains("first boundary")
        ));
        let padding = format!("--b{}", " ".repeat(300));
        assert!(matches!(
            read_all(&[padding.as_bytes()], "b").await,
            Err(MultipartError::Malformed(m)) if m.contains("padding")
        ));
        // An empty body, and the closing boundary alone.
        assert_eq!(read_all(&[], "b").await, Err(MultipartError::CutShort));
        assert_eq!(read_all(&[b"--b--"], "b").await, Ok(Vec::new()));
    }

    #[test]
    fn boundaries_from_the_content_type() {
        assert_eq!(
            boundary("multipart/form-data; boundary=abc").as_deref(),
            Some("abc")
        );
        assert_eq!(
            boundary("Multipart/Form-Data;charset=utf-8; BOUNDARY=\"a b:c\"").as_deref(),
            Some("a b:c")
        );
        for bad in [
            "multipart/mixed; boundary=abc",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "multipart/form-data; boundary=",
            "multipart/form-data; boundary=\"a \"",
            "multipart/form-data; boundary=a\u{e9}",
        ] {
            assert_eq!(boundary(bad), None, "{bad}");
        }
        let long = format!(
            "multipart/form-data; boundary={}",
            "a".repeat(MAX_BOUNDARY + 1)
        );
        assert_eq!(boundary(&long), None);
    }

    #[test]
    fn header_parameters() {
        let h = "form-data; name=plain; filename=\"x;y\\\\z\"; other=\"q\"";
        assert_eq!(header_param(h, "name").as_deref(), Some("plain"));
        assert_eq!(header_param(h, "FILENAME").as_deref(), Some("x;y\\z"));
        assert_eq!(header_param(h, "other").as_deref(), Some("q"));
        assert_eq!(header_param(h, "missing"), None);
        assert_eq!(header_param("form-data; name=\"open", "name"), None);
        assert_eq!(header_param("form-data; junk", "name"), None);
    }

    #[test]
    fn errors_read_as_sentences() {
        for (e, text) in [
            (MultipartError::NotMultipart, "multipart/form-data"),
            (MultipartError::Malformed("x"), "could not be read: x"),
            (
                MultipartError::FieldTooLong("csrf".into()),
                "csrf field is too long",
            ),
            (MultipartError::CutShort, "cut short"),
            (MultipartError::Read, "could not be read"),
        ] {
            assert!(e.to_string().contains(text), "{e}");
        }
    }
}
