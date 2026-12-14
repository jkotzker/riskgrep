//! The text layer of a document. Every content stream a page draws is read on
//! its own: the page's, then those of its forms, its annotations' appearances,
//! its patterns, its soft masks, and the glyphs of its Type 3 fonts, each once
//! for a page. hayro-interpret finds the characters and where they stand, and
//! [`Layer`] writes them down. So text is read wherever it is drawn, whatever
//! its size, colour, render mode, or layer, outside the page or a clip too, and
//! however deep in forms. Images are never decoded.
//!
//! hayro skips what it cannot read and says nothing, so this module looks for
//! that itself ([`super::flag`]).

use super::helper::{Answer, Document, PageText};
use super::{content, flag, Refusal, UNMAPPED_MAX_PERCENT};
use hayro_interpret::font::{Glyph, GlyphRun, PositionedGlyph};
use hayro_interpret::hayro_cmap::BfString;
use hayro_interpret::hayro_syntax::content::ops::TypedInstruction as Op;
use hayro_interpret::hayro_syntax::content::TypedIter;
use hayro_interpret::hayro_syntax::object::{Dict, Name, Object, ObjectIdentifier, Stream};
use hayro_interpret::hayro_syntax::page::{Page, Resources};
use hayro_interpret::hayro_syntax::{LoadPdfError, Pdf};
use hayro_interpret::kurbo::{Affine, BezPath, Point, Rect};
use hayro_interpret::{
    interpret, BlendMode, ClipPath, Context, Device, DrawMode, DrawProps, Image, ImageDrawProps,
    InterpreterCache, InterpreterSettings, InterpreterWarning, SoftMask,
};
use std::collections::{HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;

/// An operator no document has, put after a content stream to tell whether the
/// library got that far.
const END: &[u8] = b"RiskGrepEndOfStream";

/// Read every page of the document in `data`, in order.
pub fn read(data: Vec<u8>, answer: &mut Answer) {
    let doc = match Pdf::new(data) {
        Ok(doc) => doc,
        Err(LoadPdfError::Decryption(_)) => return answer.refused(Refusal::Encrypted),
        Err(_) => return answer.refused(Refusal::Structure),
    };
    let pages = doc.pages();
    let besides = catch_unwind(AssertUnwindSafe(|| content::document(&doc)));
    answer.pages(
        pages.len() as u32,
        &besides.unwrap_or(Document {
            // Something is there that could not be read.
            missing: 1,
            ..Document::default()
        }),
    );
    let mut reader = Reader::default();
    for page in pages.iter() {
        let left = answer.left();
        let read = catch_unwind(AssertUnwindSafe(|| reader.page(page, left)));
        if read.is_err() {
            // It may hold state the panic left half-made.
            reader = Reader::default();
        }
        if !answer.page(read.as_ref().ok()) {
            break;
        }
    }
    answer.done();
}

/// What is kept from one page to the next.
#[derive(Default)]
struct Reader<'a> {
    cache: InterpreterCache<'a>,
    /// Streams known to draw no text and nothing else that could.
    blank: HashSet<ObjectIdentifier>,
    /// Type 3 fonts whose glyphs were read. Text in a glyph is given to the
    /// first page with the font.
    fonts: HashSet<ObjectIdentifier>,
}

/// The streams a page draws.
#[derive(Default)]
struct Drawn<'a> {
    seen: HashSet<ObjectIdentifier>,
    /// Those not yet read, with the resources of whatever draws them.
    waiting: VecDeque<(Stream<'a>, Resources<'a>)>,
    /// Whether the stream being read draws another, seen before or not, or
    /// has something missing.
    more: bool,
    flags: u8,
}

impl<'a> Drawn<'a> {
    fn add(&mut self, stream: Stream<'a>, resources: &Resources<'a>) {
        self.more = true;
        if self.seen.insert(stream.obj_id()) {
            self.waiting.push_back((stream, resources.clone()));
        }
    }

    /// Add what `name` stands for in `named`, if that can draw text.
    fn add_named(&mut self, named: &Dict<'a>, name: &Name<'_>, resources: &Resources<'a>) {
        // First, since the library takes an object that leads to itself for a
        // missing one.
        if let Some(id) = named.get_ref(name) {
            if self.seen.contains(&id.into()) {
                self.more = true;
                return;
            }
        }
        match named.get::<Object<'a>>(name) {
            Some(Object::Stream(s)) => {
                let kind = s.dict().get::<Name<'_>>(b"Subtype");
                if kind.is_none_or(|k| k.as_ref() != b"Image") {
                    self.add(s, resources);
                }
            }
            // A shading.
            Some(Object::Dict(_)) => {}
            _ => {
                self.more = true;
                self.flags |= flag::ABSENT;
            }
        }
    }
}

impl<'a> Reader<'a> {
    /// The text of `page`, to just past `max` bytes.
    fn page(&mut self, page: &Page<'a>, max: usize) -> PageText {
        #[cfg(test)]
        tests::before_page();
        let mut layer = Layer::new(max);
        let mut drawn = Drawn::default();
        let (data, flags) = content::of_page(page);
        drawn.flags |= flags;
        self.stream(data, page, page.resources(), &mut drawn, &mut layer);
        let mut values = Vec::new();
        for annotation in content::annotations(page) {
            if let Some(look) = content::appearance(&annotation) {
                drawn.add(look, page.resources());
            }
            values.extend(content::values(&annotation));
        }
        while let Some((stream, parent)) = drawn.waiting.pop_front() {
            let id = stream.obj_id();
            if self.blank.contains(&id) {
                continue;
            }
            let (data, flags) = content::decode(&stream);
            drawn.flags |= flags;
            let own = stream.dict().get::<Dict<'a>>(b"Resources");
            let resources = own.map_or(parent, Resources::new);
            let blank = self.stream(data, page, &resources, &mut drawn, &mut layer);
            if blank && flags == 0 {
                self.blank.insert(id);
            }
        }
        // What was typed into a field or written in a note is mostly drawn too.
        for value in values {
            if !layer.text.contains(value.trim()) {
                layer.start();
                layer.text.push_str(&value);
            }
        }
        let mut out = PageText::from(layer.text);
        out.flags = drawn.flags;
        if out.flags & flag::DAMAGED != 0 {
            // What is left of a cut stream seldom ends between operators.
            out.flags &= !flag::STOPPED;
        }
        if layer.unmapped * 100 > layer.glyphs * UNMAPPED_MAX_PERCENT {
            out.flags |= flag::UNMAPPED;
        }
        out
    }

    /// Read one content stream and add what it draws to `drawn`. Returns
    /// whether it has no text and draws nothing else that might.
    fn stream(
        &mut self,
        mut data: Vec<u8>,
        page: &Page<'a>,
        resources: &Resources<'a>,
        drawn: &mut Drawn<'a>,
        layer: &mut Layer,
    ) -> bool {
        data.push(b'\n');
        data.extend_from_slice(END);
        let mut names = HashSet::new();
        let (mut text, mut sets_font, mut ended) = (false, false, false);
        drawn.more = false;
        let mut ops = TypedIter::new(&data);
        while let Some(op) = ops.next() {
            ended = false;
            match op {
                Op::ShowText(_)
                | Op::ShowTexts(_)
                | Op::NextLineAndShowText(_)
                | Op::ShowTextWithParameters(_) => text = true,
                Op::XObject(x) if names.insert((b'x', x.0.clone())) => {
                    drawn.add_named(&resources.x_objects, x.0, resources);
                }
                Op::NonStrokeColorNamed(n) => {
                    if let Some(name) = n.1.filter(|n| names.insert((b'p', (*n).clone()))) {
                        drawn.add_named(&resources.patterns, name, resources);
                    }
                }
                Op::StrokeColorNamed(n) => {
                    if let Some(name) = n.1.filter(|n| names.insert((b'p', (*n).clone()))) {
                        drawn.add_named(&resources.patterns, name, resources);
                    }
                }
                Op::SetGraphicsState(gs) if names.insert((b'g', gs.0.clone())) => {
                    let Some(state) = resources.get_ext_g_state(gs.0) else {
                        continue;
                    };
                    sets_font |= state.contains_key(b"Font");
                    let mask = state.get::<Dict<'a>>(b"SMask");
                    if let Some(group) = mask.and_then(|m| m.get::<Stream<'a>>(b"G")) {
                        drawn.add(group, resources);
                    }
                }
                Op::TextFont(t) if names.insert((b'f', t.0.clone())) => {
                    if let Some(font) = resources.get_font(t.0) {
                        self.glyphs(&font, resources, drawn);
                    }
                }
                Op::Fallback(op) => ended = &**op == END,
                _ => {}
            }
        }
        if !ended {
            drawn.more = true;
            drawn.flags |= flag::STOPPED;
        }
        if text {
            self.interpret(&data, page, resources, sets_font, drawn, layer);
        }
        !text && !drawn.more
    }

    /// Add the glyphs of a Type 3 font, which are content streams.
    fn glyphs(&mut self, font: &Dict<'a>, resources: &Resources<'a>, drawn: &mut Drawn<'a>) {
        let Some(glyphs) = font.get::<Dict<'a>>(b"CharProcs") else {
            return;
        };
        if font.obj_id().is_some_and(|id| !self.fonts.insert(id)) {
            return;
        }
        let own = font.get::<Dict<'a>>(b"Resources").map(Resources::new);
        let resources = own.as_ref().unwrap_or(resources);
        for name in glyphs.keys() {
            if let Some(glyph) = glyphs.get::<Stream<'a>>(&name) {
                drawn.add(glyph, resources);
            }
        }
    }

    /// Write the text of the content stream `data` to `layer`.
    fn interpret(
        &mut self,
        data: &[u8],
        page: &Page<'a>,
        resources: &Resources<'a>,
        sets_font: bool,
        drawn: &mut Drawn<'a>,
        layer: &mut Layer,
    ) {
        let missing = Arc::new(AtomicBool::new(false));
        let seen = Arc::clone(&missing);
        let settings = InterpreterSettings {
            // Text in a font that does not load is drawn only where it is
            // ASCII. The other warnings are about images and annotations.
            warning_sink: Arc::new(move |warning| {
                if matches!(warning, InterpreterWarning::UnsupportedFont) {
                    seen.store(true, Relaxed);
                }
            }),
            ..InterpreterSettings::default()
        };
        // Only what decides which characters are drawn, and where. Without
        // properties no layer is hidden, and without forms, patterns, and
        // masks nothing is read twice.
        let none = Dict::empty;
        let only = Resources {
            ext_g_states: match sets_font {
                true => resources.ext_g_states.clone(),
                false => none(),
            },
            fonts: resources.fonts.clone(),
            properties: none(),
            color_spaces: none(),
            x_objects: none(),
            patterns: none(),
            shadings: none(),
        };
        let everywhere = Rect::new(-1e9, -1e9, 1e9, 1e9);
        let xref = page.xref();
        let mut context = Context::new(Affine::IDENTITY, everywhere, &self.cache, xref, settings);
        layer.start();
        interpret(TypedIter::new(data), &only, &mut context, layer);
        if missing.load(Relaxed) {
            drawn.flags |= flag::MISSING;
        }
    }
}

/// The last glyph drawn.
struct Last {
    origin: Point,
    /// Where the next glyph of the same word starts.
    end: Point,
    /// Unit vector along the baseline.
    along: (f64, f64),
    /// The em, in the page's units.
    em: f64,
    space: bool,
}

struct Layer {
    text: String,
    max: usize,
    glyphs: usize,
    /// Glyphs that stand for no character the document names.
    unmapped: usize,
    last: Option<Last>,
    /// The run last drawn, when it was filled. Some render modes draw each run
    /// twice, filled and then stroked.
    filled: Option<Run>,
}

/// What tells a run of glyphs from another: its characters' codes, as a hash,
/// and where it starts and ends.
#[derive(PartialEq)]
struct Run {
    codes: u64,
    ends: [Option<Affine>; 2],
}

impl Run {
    fn of(run: &GlyphRun<'_, '_>, props: &DrawProps<'_>) -> Run {
        let glyphs = run.glyphs();
        let place = |g: Option<&PositionedGlyph<'_>>| g.map(|g| props.transform * g.transform());
        // FNV-1a, a code at a time.
        let codes = glyphs.iter().fold(0xcbf2_9ce4_8422_2325, |h: u64, g| {
            (h ^ u64::from(g.char_code())).wrapping_mul(0x0100_0000_01b3)
        });
        Run {
            codes,
            ends: [place(glyphs.first()), place(glyphs.last())],
        }
    }
}

impl Layer {
    fn new(max: usize) -> Layer {
        Layer {
            text: String::new(),
            max,
            glyphs: 0,
            unmapped: 0,
            last: None,
            filled: None,
        }
    }

    /// Begin text that does not go on where the last did.
    fn start(&mut self) {
        if !self.text.is_empty() && !self.text.ends_with('\n') {
            self.text.push('\n');
        }
        self.last = None;
        self.filled = None;
    }

    /// Write what separates `next` from the last glyph: nothing inside a
    /// word, a space for a gap along the line, else a line feed.
    fn separate(&mut self, next: &Last) {
        let Some(last) = &self.last else { return };
        let em = last.em.max(next.em).max(1e-9);
        let gap = |from: Point| {
            let (x, y) = (next.origin.x - from.x, next.origin.y - from.y);
            (
                (x * last.along.0 + y * last.along.1) / em,
                (y * last.along.0 - x * last.along.1) / em,
            )
        };
        let turned = last.along.0 * next.along.0 + last.along.1 * next.along.1 < 0.99;
        let (ahead, across) = gap(last.end);
        if turned || across.abs() > 0.5 || gap(last.origin).0 < -0.5 {
            self.text.push('\n');
        } else if ahead > 0.15 && !last.space && !next.space {
            self.text.push(' ');
        }
    }

    /// Write the characters `glyph` stands for.
    fn write(&mut self, glyph: &Glyph<'_>, at: Affine) {
        let [a, b, _, _, x, y] = at.as_coeffs();
        let scale = a.hypot(b);
        // In thousandths of an em, as the transform expects.
        let advance = match glyph {
            Glyph::Outline(g) => g.advance_width(),
            Glyph::Type3(g) => g.advance_width(),
        };
        let mut next = Last {
            origin: Point::new(x, y),
            end: at * Point::new(advance.map_or(500.0, f64::from), 0.0),
            along: if scale > 0.0 {
                (a / scale, b / scale)
            } else {
                (1.0, 0.0)
            },
            em: scale * 1000.0,
            space: false,
        };
        let code = glyph.char_code();
        let named = glyph.as_unicode();
        let blank = match &named {
            Some(BfString::Char(c)) => c.is_whitespace(),
            Some(BfString::String(s)) => s.chars().all(char::is_whitespace),
            None => code == 0x20,
        };
        next.space = blank;
        self.separate(&next);
        let before = self.text.len();
        match named {
            Some(BfString::Char(c)) => self.text.push(c),
            Some(BfString::String(s)) => self.text.push_str(&s),
            None => {}
        }
        self.glyphs += 1;
        if self.text[before..].chars().all(stands_for_nothing) {
            self.unmapped += 1;
            // Fonts without the mapping mostly keep ASCII codes, so the code
            // is the best guess. It stays counted as unmapped.
            self.text.truncate(before);
            self.text.push(match code {
                0x20..=0x7e => code as u8 as char,
                _ => char::REPLACEMENT_CHARACTER,
            });
        }
        self.last = Some(next);
    }
}

/// A character that names nothing: a font's own private codes, and the
/// values writers use for "unknown".
fn stands_for_nothing(c: char) -> bool {
    matches!(c, '\0' | char::REPLACEMENT_CHARACTER | '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..)
}

impl<'a> Device<'a> for Layer {
    fn draw_glyph_run(&mut self, run: &GlyphRun<'_, 'a>, props: DrawProps<'a>, mode: &DrawMode) {
        match mode {
            DrawMode::Stroke(_) if self.filled.take() == Some(Run::of(run, &props)) => return,
            DrawMode::Fill(_) => self.filled = Some(Run::of(run, &props)),
            _ => self.filled = None,
        }
        for g in run.glyphs() {
            if self.text.len() > self.max {
                return;
            }
            self.write(g, props.transform * g.transform());
        }
    }

    fn draw_path(&mut self, _: &BezPath, _: DrawProps<'a>, _: &DrawMode) {}
    fn push_clip_path(&mut self, _: &ClipPath) {}
    fn push_clip_rect(&mut self, _: &Rect) {}
    fn push_transparency_group(
        &mut self,
        _: f32,
        _: Option<SoftMask<'a>>,
        _: BlendMode,
        _: bool,
        _: bool,
    ) {
    }
    fn draw_image(&mut self, _: Image<'a, '_>, _: ImageDrawProps<'a>) {}
    fn pop_clip(&mut self) {}
    fn pop_transparency_group(&mut self) {}
    fn draw_rect(&mut self, _: &Rect, _: DrawProps<'a>, _: &DrawMode) {}
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf::frame;
    use crate::synth;
    use std::cell::Cell;
    use std::io::{Read, Seek};

    thread_local! {
        /// Pages to read before one panics.
        static PANIC_AFTER: Cell<Option<u32>> = const { Cell::new(None) };
    }

    pub(super) fn before_page() {
        match PANIC_AFTER.get() {
            Some(0) => {
                PANIC_AFTER.set(None);
                panic!("injected");
            }
            n => PANIC_AFTER.set(n.map(|n| n - 1)),
        }
    }

    #[test]
    fn a_page_the_library_panics_on_is_the_only_one_lost() {
        PANIC_AFTER.set(Some(1));
        let mut file = tempfile::tempfile().unwrap();
        let mut answer = Answer::new(file.try_clone().unwrap(), 1 << 20);
        read(synth::pdf(&["ONE", "TWO", "THREE"]), &mut answer);
        let mut out = Vec::new();
        file.rewind().unwrap();
        file.read_to_end(&mut out).unwrap();
        let has = |text: &str| out.windows(text.len()).any(|w| w == text.as_bytes());
        assert!(has("ONE") && !has("TWO") && has("THREE"));
        // One frame between the pages read, and the last.
        let after = out.windows(3).position(|w| w == b"ONE").unwrap() + 3;
        assert_eq!(out[after], frame::FAILED);
        assert_eq!(out.last(), Some(&frame::DONE));
    }
}
